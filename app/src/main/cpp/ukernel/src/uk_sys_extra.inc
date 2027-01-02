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
#define UKX_ENOKEY 126 /* dual-diff phase3: add_key 未知类型 */
#define UKX_EKEYREVOKED 128
#define UKX_E2BIG 7
#define UKX_EKEYEXPIRED 127
#define UKX_EDEADLK 35 /* dual-diff phase12: keyctl LINK 成环 */
#define UKX_EOPNOTSUPP 95 /* dual-diff phase12: keyctl UPDATE 类型不支持 */

/* 目录子项快照 (inotify/fanotify 目录事件差分共用)。
 * distro phase55: 旧定长 48 内嵌截断改堆上懒分配上限 256。
 * distro phase82: 256 仍截断 (超 256 子项第 257 项起漏报),
 * 改动态扩容 256 起倍增无固定上限 (受 UK_NFILE 约束);
 * child_cap 随槽记录, 释放点 rm_watch/ONESHOT/实例关闭
 * (inotify) 与 REMOVE/FLUSH/实例关闭 (fanotify) 同步清零,
 * 槽位复用前指针必 NULL 且 cap 必 0。 */
#define UKX_CHILD_CAP 256
#define UKX_XATTR_MAX 16384 /* phase31 xattr 表扩容上限 */
typedef struct { char name[64]; uint32_t len, mode, uid, gid;
                 int64_t mtime_ns;
                 uint64_t xfp; /* rootfs-boot phase25 xattr 指纹 */
                 uint32_t mod_gen, attr_gen; /* phase26 生成计数 */ }
    ukx_child;
/* intercept phase121: mount/filesystem mark 全 fs
 * 快照项 (路径序差分 MODIFY/ATTRIB/CREATE/DELETE)。 */
typedef struct { char path[UK_PATH_CAP];
                 uint32_t len, mode, uid, gid;
                 int64_t mtime_ns; uint64_t xfp;
                 uint32_t mod_gen, attr_gen; int32_t fi; }
    ukx_fan_all121;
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
             int oom_score_adj; /* DIRECT-EXEC-INIT25 */
             /* DIRECT-EXEC-INIT26: audit loginuid/sessionid;
              * loginuid_set=0 未设置 (读面 4294967295)。 */
             uint32_t loginuid, sessionid; int loginuid_set;
             /* DIRECT-EXEC-INIT27: /proc/<pid>/io 计数
              * (task_io_accounting 形); fork 新 pid 无槽
              * 自零起, 退出清防 pid 复用。 */
             uint64_t io_rchar, io_wchar, io_syscr, io_syscw,
                      io_read_bytes, io_write_bytes;
             /* DIRECT-EXEC-INIT28: /proc/<pid>/syscall 当前
              * syscall 快照; sc_valid=0 运行态回 -1 全零形,
              * uk_sys 入口登记出口清, 退出清防 pid 复用。 */
             int sc_valid; int32_t sc_nr;
             uint64_t sc_args[6], sc_sp, sc_pc;
             int sched_policy, sched_prio; uint32_t fsuid, fsgid;
             /* DIRECT-EXEC-INIT34: uclamp 请求值 (缺省
              * 0/1024, sched_setattr UTIL_CLAMP 标志写面,
              * getattr 与 /proc/<pid>/sched 同单源)。 */
             uint32_t util_min, util_max;
             /* DIRECT-EXEC-INIT35: SCHED_FLAG_RESET_ON_FORK
              * per-task 存读 (getattr sched_flags 回读该位;
              * fork 子 px 新槽缺省 OTHER/nice0/prio0 本即
              * reset 形)。 */
             int sched_reset_on_fork;
             /* DIRECT-EXEC-INIT36: SCHED_DEADLINE 参数
              * (runtime/deadline/period 有效值, period=0
              * 存 deadline) 与 RECLAIM/DL_OVERRUN 位;
              * 非 deadline policy 恒零不回读。 */
             uint64_t dl_runtime, dl_deadline, dl_period;
             uint32_t dl_flags;
             uint32_t unshare_flags;
             /* phase69 亲和性请求集截断形 (mask & online);
              * 0=未设置, getaffinity 回 online 全集。guest
              * 画像单 CPU online={0}; 直调有效集判定面见
              * uk_chip_profile_affinity_effective。 */
             uint64_t affinity_mask; } px[UK_NPROC];
    uint32_t audit_session_next; /* INIT26: sessionid 计数 */
    /* rootfs-boot phase31: xattr 表堆上动态扩容 (128 起
     * 倍增至 UKX_XATTR_MAX, 超限响亮 ENOSPC), 硬链接组
     * 副本不再受 128 条总上限挤占。 */
    struct ukx_xattr_ent { int used; char path[UK_PATH_CAP],
             name[64]; uint8_t val[256]; uint32_t vlen; }
        *xattr;
    int xattr_cap;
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
                      uint32_t ident106; /* CVE phase106:
                        * watch 身份 (link_grp/gen), rename
                        * 覆盖换 inode 判 DELETE_SELF */
                      ukx_child *child; } watch[UK_NWATCH];
             struct { int wd; uint32_t mask, cookie;
                      char name[64]; } q[UK_NINOTIFYQ]; } inotify[UK_NINOTIFY];
    /* distro phase56: mq/msgq 槽 data 指针化懒分配 (发送按实际
     * len 堆分配), 条长扩 8192 不内嵌 (旧内嵌两表各
     * 64x256x8192 ~134MB 且整表 memset)。不变量: 槽 >=nmsg
     * 的 data 必 NULL; 接收/销毁释放后清尾槽, 复用无陈旧。 */
    struct { int used, ref, unlink_pending; char name[64];
             uint32_t maxmsg, msgsize, nmsg;
             uint32_t mode, uid, gid; /* distro phase143: mq
               * 对象文件面 mode/属主 (creat/mq_open 参数) */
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
    struct { int used, revoked; int32_t id; char type[32], desc[4096]; /* dual-diff phase9: desc 存储扩至 4096 字节 (phase7 登记真内核描述上限), payload 扩至 32767 (user 上限), phase8 余差销账 */
             /* dual-diff phase8: desc 63->511 字节、payload
              * 512->8192 字节存储扩围 (真内核 user payload
              * 上限 32767、描述远超 63, 旧面上限内合法形
              * 假拒绝; 余差登记未冒充对齐)。 */
             uint8_t payload[32767]; /* dual-diff phase9 */ uint32_t plen;
             uint32_t uid13, gid13, perm13; /* dual-diff phase13: CHOWN/SETPERM 存储, DESCRIBE 回读 (旧面恒 0/0/3f010000 硬编码) */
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
             /* CVE phase89: 注册槽钉 fd 身份 gen (同 phase85
              * 武装表口径) — 旧面只存裸 fd 号: 注册后关 fd、
              * 同号复用给无关 pipe, FIXED_FILE 提交解析到
              * 复用号投递数据; 真内核注册持 file 引用。
              * 各赋值面 (REGISTER_FILES/FILES_UPDATE/
              * FILES2/UPDATE2/direct descriptor/SEND_FD)
              * 盖 gen, 各解析面经 ukx_fixed_fd_cve89 复核,
              * 身份不符 -EBADF 不服务复用号。只放行不变。 */
             uint32_t file_gens[64];
             /* CVE phase99: 注册槽持 description 副本
              * (同 fdstore 存副本口径) — phase89 只钉
              * fd+gen, 原号关闭即 binder 整表清理/epoll
              * 摘条目, 槽引用形同虚设。副本供 binder
              * close/discard 与 epoll liveness 持有扫描;
              * 清槽/替换/注销/环回收释放副本走
              * discard97 末持有清理。FIXED_FILE 关后
              * 服务仍 -EBADF (phase89 安全方向登记)。 */
             uk_fd file_copies99[64];
             uint32_t nbuffers; uint64_t buffers[64][2];
             /* syscall_fail phase73: RSRC_TAGS(1<<10) 资源
              * tag 表 (REGISTER_FILES2/BUFFERS2 与
              * *_UPDATE2 写入, 旧注册面清零; SKIP 更新
              * 不动 tag)。 */ 
             uint64_t file_tags[64], buf_tags[64];
             /* syscall_fail phase60: setup flags + WAIT_ARG
              * 注册等待区 (MEM_REGION 33/EXT_ARG_REG 32) */
             uint32_t setup_flags; int enabled;
             /* syscall_fail phase88: SQPOLL 线程面
              * sq_thread_cpu/idle (setup 回填同源)。 */
             uint32_t sq_thread_cpu, sq_thread_idle;
             uint32_t wait_region, wait_region_size;
             /* syscall_fail phase63: 内核分配等待区
              * (MEM_REGION desc 非 TYPE_USER) 的
              * mmap_offset, 0=用户区/未注册。 */
             uint32_t wait_region_mmap_off;
             /* SELinux 可执行机制 phase47: 等待区被 munmap/
              * MAP_FIXED/mremap 截断或落点覆盖后脱钩 pin
              * 快照 (真内核注册页 pin, 覆盖不改 pin 内容;
              * 旧面只存地址, 同址新映射无关内容被 EXT_ARG
              * 当 reg_wait 消费)。detached 时 EXT_ARG 读
              * pin 不读 guest 地址; 内核分配区同偏移重映射
              * 成功点接回 pin 内容恢复活面。size<=4096。 */
             int wait_region_detached;
             /* SELinux 可执行机制 phase50: fork 子进程
              * DONTFORK/WIPEONFORK 覆盖等待区时 pin 按
              * 子 pid 脱钩 (子 EXT_ARG 读 pin, 父活面
              * 不变; 多子覆盖后者胜登记)。 */
             uint32_t wait_region_detached_pid;
             /* SELinux 可执行机制 phase77: 脱钩 pin 消费
              * pid 名单 (子/孙/曾孙同读 pin; 单槽旧面子
              * fork 孙时 DONTFORK 孙不入面、WIPEONFORK
              * pin 被子清零区覆写且改记孙, 两代同失)。
              * 活面进程 fork 重快照重置名单 (多子后者
              * 胜旧登记), 脱钩进程 fork 只追加不重快照。
              * 上界 16, 满覆写末槽登记。phase78 起名单
              * 只留账面, 消费判定走 per-proc 继承掩码
              * wait_pin_mask78 (无代际上界)。 */
             uint32_t wait_region_detached_pids[16];
             int wait_region_detached_npids;
             uint8_t wait_region_pin[4096];
             /* syscall_fail phase62: REGISTER_RESTRICTIONS(11)
              * allowlist。disabled 期单次注册, 启用后执法
              * (register/SQE 未允许 -EACCES); disabled 期
              * 注册面不受限 (man)。位图上界 64 为模型口径。 */
             int restr_registered;
             uint64_t restr_reg_ops, restr_sqe_ops;
             uint8_t restr_flags_allowed, restr_flags_required;
             /* syscall_fail phase67: REGISTER_PERSONALITY(9)/
              * UNREGISTER_PERSONALITY(10) 凭据 id 表 (模型
              * 上界 16/环, id 单调不即时复用); SQE
              * personality@42 非零须在表内否则 CQE
              * -EINVAL。guest uid0 单凭据, 注册 id 即当前
              * 凭据快照面。 */
             int pers_ids[16]; int pers_next;
             /* syscall_fail phase68: IORING_FEAT_NODROP
              * (1<<1) CQ 溢出暂存队列 (模型上界 1024/环,
              * 满时覆写最旧登记); CQ 满时 CQE 入队不覆写
              * 未读槽, enter 时按序 flush 入腾空槽,
              * sq flags IORING_SQ_CQ_OVERFLOW(1<<1) 随
              * 暂存非空置/清, cq overflow 字段累计入队数。 */
             struct { uint64_t user_data; int32_t res;
                      uint32_t flags; } cq_stash[1024];
             uint32_t cq_stash_head, cq_stash_len;
             uint32_t cq_overflow_total;
             /* syscall_fail phase74: IOWQ worker 面
              * (REGISTER_IOWQ_AFF 17/UNREGISTER 18/
              * IOWQ_MAX_WORKERS 19)。aff 为 cpu_set
              * 字节面 (上界 128B=1024 cpu 模型口径),
              * aff_set 区分未注册/已注册; max[0]=bound
              * max[1]=unbound, 0=未设走模型缺省
              * (bound 4/unbound 16, 真内核按在线 cpu
              * 派生, 此处登记模型口径不冒充)。 */
             uint8_t iowq_aff[128]; uint32_t iowq_aff_size;
             int iowq_aff_set; uint32_t iowq_max[2];
             /* syscall_fail phase84: pbuf ring 供给缓冲组
              * (REGISTER_PBUF_RING 22/UNREGISTER 23/STATUS
              * 26, 模型上界 4 组/环) + RECV_MULTISHOT 武装
              * 表 (上界 4/环, enter 时服务, 无数据保持武装
              * 不投 CQE, 缓冲耗尽 -ENOBUFS/EOF/错误终局
              * 解武装)。head 为宿主侧 u16 单调计数, guest
              * ring tail@+14 同口径, bufs[i] 16B
              * {addr,len,bid,resv}。last_cqe_flags84 为
              * BUFFER_SELECT 单发 CQE flags 侧信道。 */
             struct { int used; uint16_t bgid, head;
                      uint32_t ring_addr, entries; } pbuf84[4];
             /* syscall_fail phase95: PROVIDE_BUFFERS(31)/
              * REMOVE_BUFFERS(32) 经典供给缓冲组 (模型
              * 上界 4 组/环 x 64 缓冲/组, FIFO 队列,
              * 与 pbuf ring 组同 bgid 空间互斥)。
              * BUFFER_SELECT 消费经 peek 回退面同源。 */
             struct { int used; uint16_t bgid; int n;
                      struct { uint32_t addr, len;
                               uint16_t bid; } bufs[64]; }
                 classic95[4];
             /* CVE phase85: 武装条目钉 fd 身份 gen (fd 条目
              * 全局唯一代号, fork 拷贝同 gen)。旧面只存裸
              * fd 号: 关武装 fd 后同号复用给无关文件/socket,
              * enter 服务面对新文件投递旧 user_data (共享环
              * 跨进程 enter 同形, 他进程 fd 表同号异文件);
              * 真内核持 file 引用。身份不符终局 -EBADF
              * 解武装, 不对复用号服务。只放行不变。 */
             struct { int used; int32_t fd; uint64_t user_data;
                      uint16_t bgid; uint32_t msg_flags;
                      uint32_t len_cap;
                      uint32_t fd_gen_cve85;
                      /* syscall_fail phase105: READ_
                       * MULTISHOT(49) 同表武装 (is_read
                       * 区分 RECV27, off105=-1 当前位/
                       * >=0 pread 推进位)。 */
                      int is_read105; int64_t off105;
                      uk_fd copy100; /* CVE phase100 */ } ms84[4];
             /* syscall_fail phase87: POLL_ADD 武装表
              * (上界 4/环, enter 时服务; 未就绪无 CQE,
              * 就绪投 res=revents, multishot 带 F_MORE
              * 常驻, 单发投后解武装)。events 为
              * poll32_events(len@24, 0 时 rwf 兼容面)。 */
             struct { int used; int32_t fd; uint64_t user_data;
                      uint32_t events; int multishot;
                      uint32_t fd_gen_cve85; /* CVE phase85 */
                      uk_fd copy100; /* CVE phase100 */ }
                 poll87[4];
             /* syscall_fail phase89: SPLICE(30) 阻塞 waiter
              * 武装表 (上界 4/环, enter 时服务重执; 源
              * pipe 空/目标 pipe 满等阻塞面无 CQE 武装,
              * 就绪重执投终局 CQE 解武装。存整条 SQE
              * 快照: 显式偏移 lseek 定位/恢复文件位随
              * 重执同源 (phase77 偏移快照交互), FIXED_
              * FILE 在武装时解析为真 fd 并清标志。) */
             /* syscall_fail phase90: TEE(33) 阻塞面同
              * 表武装 (源空/目标满, enter 重执; 与
              * SPLICE 共用 4/环上界, 取消 OP 键按
              * SQE opcode 区分 30/33)。 */
             /* CVE phase86: SQE 快照武装表钉 fd 身份
              * (同 phase85 ms84/poll87 口径) — 快照内
              * 裸 fd 号关后同号复用给无关文件, enter
              * 重执会对新文件服务旧 user_data (splice
              * 搬新 pipe 数据/epoll_wait 报新实例就绪);
              * 真内核持 file 引用。武装时钉有效 fd 号
              * (FIXED_FILE 已解析)+gen, splice 双 fd
              * 同钉, 身份不符终局 -EBADF 解武装。
              * wait96 仅 WAITID P_PIDFD(idtype3, fd 为
              * pidfd) 钉版, P_ALL/P_PID/P_PGID 与
              * FUTEX fd 非文件面 fd_cve86=-2 不钉。
              * 只放行不变。 */
             struct { int used; uint8_t sqe[64];
                      int32_t fd_cve86; uint32_t fd_gen_cve86;
                      int32_t fd2_cve86;
                      uint32_t fd2_gen_cve86;
                      uk_fd copy100, copy2_100; /* CVE100 */
                      int perm_done138; /* intercept138 */ }
                 splice89[4];
             /* syscall_fail phase96: WAITID(50)/
              * FUTEX_WAIT(51) 武装表 (上界 4/环,
              * enter 时服务重执; 子进程未退出/
              * futex 值未变无 CQE 武装, 完成投
              * 终局 CQE 解武装。存整条 SQE 快照,
              * 取消面同 splice89 口径。) */
             struct { int used; uint8_t sqe[64];
                      int32_t fd_cve86; /* CVE phase86 */
                      uint32_t fd_gen_cve86;
                      /* syscall_fail phase106: WAITV
                       * requeue move 覆盖表 — 条目
                       * uaddr 在 guest 数组面, move
                       * 不改写 guest 内存, 有效地址
                       * 记槽内覆盖 (moved 置位条目
                       * 以 wv_addr106 为准), wake/
                       * requeue 按有效地址匹配, 链式
                       * move 同源。武装时清 moved。 */
                      uint64_t wv_addr106[128];
                      uint8_t wv_moved106[128];
                      /* syscall_fail phase107: WAITV
                       * 条目快照 — 武装时 val/uaddr/
                       * flags 入槽 (uaddr 快照即
                       * wv_addr106 初值, move 改记
                       * 有效地址), 武装后 guest 改写
                       * 数组不改等待者身份/不终局,
                       * wake/requeue/服务全按快照。 */
                      uint64_t wv_val107[128];
                      uint32_t wv_flags107[128];
                      int32_t pid148; /* phase148 武装者 pid */
                      /* syscall_fail phase149: 武装
                       * futex 身份键快照 — kf/ka 同
                       * uk_futex_key 口径 (shared
                       * 文件映射 kf>=0/ka=文件偏移,
                       * hostfile kf<=-2), sh149=武装
                       * 址在 MAP_SHARED 区。kf==-1
                       * 且 !sh149 为 mm 绑定 (private
                       * 或 shared 私有映射), 异 pid
                       * wake/requeue 不匹配 (宿主
                       * 实测子进程 shared wake 私有
                       * 匿名同 VA 回 0); sh149 匿名
                       * 共享映射跨进程同 VA 照唤醒。 */
                      int32_t kf149; uint32_t ka149;
                      uint8_t sh149;
                      int32_t wv_kf149[128];
                      uint32_t wv_ka149[128];
                      uint8_t wv_sh149[128];
                      uint64_t seq154; /* phase154 入队序 */
                      uk_fd copy100; /* CVE phase100 */ }
                 wait96[4];
             /* syscall_fail phase99: EPOLL_WAIT(59)/
              * ACCEPT(13) 武装表 (上界 4/环, enter
              * 时服务重执; 未就绪/无待连接无 CQE
              * 武装, 就绪/有连接投终局 CQE 解武装。
              * 存整条 SQE 快照, 取消面同 wait96
              * 口径。) */
             struct { int used; uint8_t sqe[64];
                      int32_t fd_cve86; /* CVE phase86 */
                      uint32_t fd_gen_cve86;
                      uk_fd copy100; /* CVE phase100 */ }
                 wait99[4];
             /* syscall_fail phase100: CONNECT(16) 武装
              * 表 (上界 4/环, enter 时服务重执; unix
              * backlog 满/hostfd EINPROGRESS 未完成
              * 无 CQE 武装, 完成/错误投终局 CQE 解
              * 武装。存整条 SQE 快照, 取消面同
              * wait99 口径。) */
             struct { int used; uint8_t sqe[64];
                      int32_t fd_cve86; /* CVE phase86 */
                      uint32_t fd_gen_cve86;
                      uk_fd copy100; /* CVE phase100 */ }
                 conn100[4];
             /* intercept phase117: io_uring perm 武装表
              * (READ/READV/READ_FIXED/OPENAT/OPENAT2
              * 未裁决无 CQE 武装 4/环, enter 服务重执;
              * SPLICE 同面走 splice89 既有武装。存整条
              * SQE 快照, fd 身份钉版同 conn100, OPENAT
              * dirfd=-100 无身份面 fd_cve86=-100。) */
             struct { int used; uint8_t sqe[64];
                      int32_t fd_cve86;
                      uint32_t fd_gen_cve86;
                      uk_fd copy100; /* CVE phase100 */ }
                 perm117[4];
             uint32_t last_cqe_flags84;
             /* intercept phase104: register 27..30 状态
              * (NAPI busy-poll 设置/等待时钟 id; 缺省
              * busy 0/prefer 0/clock CLOCK_MONOTONIC=1,
              * memset 零值 clockid 按缺省读)。 */
             uint32_t napi_busy_poll_to; int napi_prefer;
             int napi_set; uint32_t clockid104;
             /* intercept phase106: MSG_RING 自环投递暂存 —
              * enter 本地 cq_tail 未回写环头, exec 直投
              * 自环会与本条 CQE 同槽覆写; exec 存目标
              * CQE 于此, enter 投递表目标先本条后同批
              * 投递。跨环直投目标环头。只放行不变。 */
             int msg106_pending; uint64_t msg106_ud;
             int32_t msg106_res; uint32_t msg106_flags;
           } uring[UK_NURING];
    /* syscall_fail phase56: 注册环 fd 表 (REGISTER_RING_FDS
     * 20/UNREGISTER 21, man io_uring_register: 每任务至多
     * 16 个, offset -1 分配/显式指定, enter 带
     * ENTER_REGISTERED_RING(16) 时 fd 为 offset)。真内核
     * 按 task 登记, 此处按 (pid,tid) 分槽, 子线程/子进程
     * 不继承; 登记持有 uring ref, 关真 fd 后注册面仍可用,
     * 注销释放。全局槽 256 = 多任务上界, 满 ENOSPC。 */
    struct { int used; uint32_t pid, tid, off; int idx; }
        ringfds[256];
    struct { int used, ref; uint32_t flags, event_flags;
             int qhead, qlen;
             int closed101; /* CVE phase101: 组已关闭但
              * perm verdict 未被 opener 消费, 槽保留
              * 不复用, core 仍认已裁决 DENY/ALLOW */
             struct { int used; char path[UK_PATH_CAP];
                      uint64_t mask, ignored_mask;
                      int ignored_surv; /* phase22 SURV_MODIFY */
                      int ignored_new; /* phase23 FAN_MARK_IGNORE */
                      int exists; uint32_t len, mode, uid, gid;
                      int64_t mtime_ns;
                      uint64_t xfp; /* phase25 xattr 指纹 */
                      uint32_t mod_gen, attr_gen; /* phase26 */
                      int is_dir, nchild, child_cap; ukx_child *child;
                      uint32_t mark_flags116; /* intercept phase116:
                       * FAN_MARK_MOUNT0x10/FILESYSTEM0x100 存面,
                       * 此前 flags 未存 perm 只能精确路径。 */
                      ukx_fan_all121 *all121; /* intercept
                       * phase121: mount/fs 全 fs 快照 */
                      int nall121, all_cap121;
                    } mark[UK_NMARK];
             struct { uint64_t mask; int32_t file; uint32_t pid;
                      int perm; /* intercept phase113: pending 槽+1 */ }
                 q[UK_NFANQ];
             /* intercept phase113: OPEN_PERM pending 对账表。
              * verdict 0 待裁决 1 ALLOW 2 DENY; evfd 为事件
              * 投递时分配的 guest fd (response 对账键, -1 未
              * 投递)。组关闭 outstanding 全 ALLOW 放行。 */
             struct { int used; int32_t file; uint32_t pid, tid;
                      int32_t evfd; int verdict; uint64_t mask;
                      uint32_t evgen; /* CVE phase90: 投递时
                       * evfd gen 钉版, response 复核当前 fd
                       * gen, 关后同号复用/未用不裁决 */ } perm[16];
           } fan[UK_NFAN];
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
        s->xattr_cap = 128;
        s->xattr = (struct ukx_xattr_ent *)xmalloc(
            sizeof(*s->xattr) * (size_t)s->xattr_cap);
        snprintf(s->hostname, sizeof(s->hostname), "ukernel");
        snprintf(s->domainname, sizeof(s->domainname), "(none)");
        k->sys_extra = s;
    }
    return (uk_extra_state *)k->sys_extra;
}
/* CVE phase104: SCM 在途/io_uring 槽文件条目持有
 * 扫描 (ukernel.c 前置声明): 全部 socket 接收队列
 * 段副本 + io_uring 注册槽副本 + 武装槽副本中找同
 * 文件条目持有者 (FILE 面, 或已删 FIFO 节点 PIPE
 * 面同 uk_file_fd_refs 口径)。excl 为正在释放的
 * 副本本身不自认持有。sys_extra 未建时 uring 面
 * 无槽, 只扫 SCM 段队列不分配。 */
static int ukx_file_match104(uk_kernel *k, const uk_fd *c,
                             uint32_t fi,
                             const uk_fd *excl) {
    if (c == excl || !c->used || c->file != fi) return 0;
    if (c->kind == UK_FD_FILE) return 1;
    return c->kind == UK_FD_PIPE && k->files[fi].used &&
           (k->files[fi].mode & 0170000u) == 0010000u &&
           k->files[fi].fifo_pipe == (uint32_t)(c->obj + 1);
}
static int uk_inflight_file_holder104(uk_kernel *k,
                                      uint32_t fi,
                                      const uk_fd *excl) {
    uk_extra_state *s = (uk_extra_state *)k->sys_extra;
    int i, j;
    if (fi >= UK_NFILE) return 0;
    for (i = 0; i < UK_NSOCK; i++) {
        uk_sockseg *seg;
        if (!k->socks[i].used) continue;
        for (seg = k->socks[i].head; seg; seg = seg->next)
            for (j = 0; j < seg->nfds && j < 8; j++)
                if (ukx_file_match104(k, &seg->fds[j], fi,
                                      excl))
                    return 1;
    }
    if (!s) return 0;
    for (i = 0; i < UK_NURING; i++) {
        if (!s->uring[i].used) continue;
        for (j = 0; j < s->uring[i].nfiles && j < 64; j++)
            if (ukx_file_match104(
                    k, &s->uring[i].file_copies99[j], fi,
                    excl))
                return 1;
        for (j = 0; j < 4; j++) {
            if (s->uring[i].ms84[j].used &&
                ukx_file_match104(
                    k, &s->uring[i].ms84[j].copy100, fi,
                    excl))
                return 1;
            if (s->uring[i].poll87[j].used &&
                ukx_file_match104(
                    k, &s->uring[i].poll87[j].copy100, fi,
                    excl))
                return 1;
            if (s->uring[i].splice89[j].used &&
                (ukx_file_match104(
                     k, &s->uring[i].splice89[j].copy100,
                     fi, excl) ||
                 ukx_file_match104(
                     k, &s->uring[i].splice89[j].copy2_100,
                     fi, excl)))
                return 1;
            if (s->uring[i].wait96[j].used &&
                ukx_file_match104(
                    k, &s->uring[i].wait96[j].copy100, fi,
                    excl))
                return 1;
            if (s->uring[i].wait99[j].used &&
                ukx_file_match104(
                    k, &s->uring[i].wait99[j].copy100, fi,
                    excl))
                return 1;
            if (s->uring[i].conn100[j].used &&
                ukx_file_match104(
                    k, &s->uring[i].conn100[j].copy100, fi,
                    excl))
                return 1;
            if (s->uring[i].perm117[j].used &&
                ukx_file_match104(
                    k, &s->uring[i].perm117[j].copy100, fi,
                    excl))
                return 1;
        }
    }
    return 0;
}
/* CVE phase105: fanotify 队列/perm 槽持有扫描。
 * 事件未投递 (q 内 file 下标) 与 perm pending 槽
 * (file 下标) 都是隐藏条目持有者; sys_extra 未建
 * 无 fan 表不分配。 */
static int uk_watch_file_holder105(uk_kernel *k,
                                   uint32_t fi) {
    uk_extra_state *s = (uk_extra_state *)k->sys_extra;
    int i, j;
    if (!s || fi >= UK_NFILE) return 0;
    for (i = 0; i < UK_NFAN; i++) {
        /* CVE phase106: closed101 组队列已随组关闭丢弃
         * 不再持有, 但 perm 槽保留待 opener 消费仍是
         * 持有者 (旧面整组跳过, 消费前条目可被回收
         * 复用、verdict 串到新文件)。 */
        if (!s->fan[i].used && !s->fan[i].closed101)
            continue;
        for (j = 0; s->fan[i].used && j < s->fan[i].qlen;
             j++) {
            int h = (s->fan[i].qhead + j) % UK_NFANQ;
            if (s->fan[i].q[h].file == (int32_t)fi)
                return 1;
        }
        for (j = 0; j < 16; j++)
            if (s->fan[i].perm[j].used &&
                s->fan[i].perm[j].file == (int32_t)fi)
                return 1;
    }
    return 0;
}
/* CVE phase106: 队列事件/perm 槽释放面末持有回收。
 * 合成 fd 同 phase105 事件丢弃面调 reclaim103;
 * 仍有其它持有者 (proc fd/存副本/在途/余队列槽)
 * 时 reclaim103 自行保留。调用方须先摘本持有者。 */
static void uk_watch_discard106(uk_kernel *k, int32_t fi) {
    uk_fd tmp106;
    if (fi < 0 || fi >= (int32_t)UK_NFILE) return;
    memset(&tmp106, 0, sizeof(tmp106));
    tmp106.used = 1; tmp106.kind = UK_FD_FILE;
    tmp106.file = (uint32_t)fi;
    uk_tmpfile_reclaim103(k, &tmp106);
}
/* CVE phase99: 注册槽存活持有扫描 + 槽赋值/释放单源。
 * 赋值先装新副本再释放旧副本 (同 gen 重注册时旧副本
 * discard 扫描认新副本为持有者, 不误清理); 释放先清
 * 槽再 discard (excl=旧副本本地拷贝, 不自认持有)。
 * binder 副本释放走 uk_binder_discard97 同末关口径;
 * 其余 kind 只清副本 (对象 ref 面未接注册引用登记)。
 * sys_extra 未建不分配 (binder close 路径可达)。 */
static uk_fd *uk_uring_reg_holder99(uk_kernel *k,
                                    uint32_t gen,
                                    const uk_fd *excl,
                                    int binder_dom) {
    uk_extra_state *s = (uk_extra_state *)k->sys_extra;
    int i, j;
    if (!s || !gen) return NULL;
    for (i = 0; i < UK_NURING; i++) {
        if (!s->uring[i].used) continue;
        for (j = 0; j < s->uring[i].nfiles && j < 64; j++) {
            uk_fd *c = &s->uring[i].file_copies99[j];
            if (c == excl || !c->used || c->gen != gen)
                continue;
            if (binder_dom >= 0) {
                if (c->kind == UK_FD_BINDER &&
                    c->dev == binder_dom) return c;
            } else if (c->kind != UK_FD_EPOLL) return c;
        }
    }
    return NULL;
}
static void ukx_reg_slot_release99(uk_kernel *k, uk_fd *old) {
    if (!old->used) return;
    if (old->kind == UK_FD_BINDER)
        uk_binder_discard97(k, old);
    /* CVE phase104: 注册/武装槽副本释放为已 unlink
     * 隐藏条目末持有时同末关口径回收 (槽已清/已装
     * 新副本, excl=旧副本本地拷贝不自认持有)。 */
    uk_tmpfile_reclaim103(k, old);
    /* CVE phase99: 槽副本持对象引用 (pipe readers 等),
     * 释放对称减 (binder discard 先行同末关口径)。 */
    uk_fd_obj_ref(k, old, -1);
}
static void ukx_reg_slot_set99(uk_kernel *k, int idx,
                               int slot, int32_t fd,
                               uint32_t gen,
                               const uk_fd *copy) {
    uk_extra_state *s = uk_extra(k);
    uk_fd old = s->uring[idx].file_copies99[slot];
    s->uring[idx].files[slot] = fd;
    s->uring[idx].file_gens[slot] = gen;
    if (copy) s->uring[idx].file_copies99[slot] = *copy;
    else if (fd >= 0 && fd < (int32_t)UK_NFD &&
             k->fds[fd].used) {
        s->uring[idx].file_copies99[slot] = k->fds[fd];
        s->uring[idx].file_copies99[slot].gen = gen;
    } else
        memset(&s->uring[idx].file_copies99[slot], 0,
               sizeof(uk_fd));
    if (s->uring[idx].file_copies99[slot].used)
        uk_fd_obj_ref(k,
                      &s->uring[idx].file_copies99[slot], 1);
    ukx_reg_slot_release99(k, &old);
}
static void ukx_reg_slot_clear99(uk_kernel *k, int idx,
                                 int slot) {
    uk_extra_state *s = uk_extra(k);
    uk_fd old = s->uring[idx].file_copies99[slot];
    s->uring[idx].files[slot] = -1;
    s->uring[idx].file_gens[slot] = 0;
    memset(&s->uring[idx].file_copies99[slot], 0,
           sizeof(uk_fd));
    ukx_reg_slot_release99(k, &old);
}
static void ukx_reg_clear_all99(uk_kernel *k, int idx) {
    uk_extra_state *s = uk_extra(k);
    int j, n = s->uring[idx].nfiles;
    for (j = 0; j < n && j < 64; j++)
        ukx_reg_slot_clear99(k, idx, j);
    s->uring[idx].nfiles = 0;
}
/* CVE phase100: io_uring 武装槽存活持有扫描。武装
 * 条目 (ms84/poll87/splice89 双 fd/wait96/wait99/
 * conn100/perm117) 此前只钉 fd+gen (phase85/86),
 * 不持 description 副本: binder fd 武装后关原号整表
 * 清理杀节点含 ctx mgr, epoll 目标武装后关原号
 * wait 摘条目, 武装引用形同虚设。现武装入账同存
 * 副本 (+对象引用), binder close/discard 与 epoll
 * liveness 扫武装槽同 gen 持有者 (excl=正在释放的
 * 副本本地拷贝不自认, 解武装先 used=0 再释放);
 * 解武装/取消/POLL_REMOVE/环回收释放副本走
 * discard97 末持有清理。武装服务关后终局 -EBADF
 * (phase85/86 安全方向维持)。sys_extra 未建不分配。 */
static uk_fd *ukx_armed_match100(uk_fd *c, uint32_t gen,
                                 const uk_fd *excl,
                                 int binder_dom) {
    if (c == excl || !c->used || c->gen != gen) return NULL;
    if (binder_dom >= 0)
        return (c->kind == UK_FD_BINDER &&
                c->dev == binder_dom) ? c : NULL;
    return c->kind != UK_FD_EPOLL ? c : NULL;
}
static uk_fd *uk_uring_armed_holder100(uk_kernel *k,
                                       uint32_t gen,
                                       const uk_fd *excl,
                                       int binder_dom) {
    uk_extra_state *s = (uk_extra_state *)k->sys_extra;
    int i, j; uk_fd *r;
    if (!s || !gen) return NULL;
    for (i = 0; i < UK_NURING; i++) {
        if (!s->uring[i].used) continue;
        for (j = 0; j < 4; j++) {
            if (s->uring[i].ms84[j].used &&
                (r = ukx_armed_match100(
                     &s->uring[i].ms84[j].copy100,
                     gen, excl, binder_dom))) return r;
            if (s->uring[i].poll87[j].used &&
                (r = ukx_armed_match100(
                     &s->uring[i].poll87[j].copy100,
                     gen, excl, binder_dom))) return r;
            if (s->uring[i].splice89[j].used) {
                if ((r = ukx_armed_match100(
                         &s->uring[i].splice89[j].copy100,
                         gen, excl, binder_dom))) return r;
                if ((r = ukx_armed_match100(
                         &s->uring[i].splice89[j].copy2_100,
                         gen, excl, binder_dom))) return r;
            }
            if (s->uring[i].wait96[j].used &&
                (r = ukx_armed_match100(
                     &s->uring[i].wait96[j].copy100,
                     gen, excl, binder_dom))) return r;
            if (s->uring[i].wait99[j].used &&
                (r = ukx_armed_match100(
                     &s->uring[i].wait99[j].copy100,
                     gen, excl, binder_dom))) return r;
            if (s->uring[i].conn100[j].used &&
                (r = ukx_armed_match100(
                     &s->uring[i].conn100[j].copy100,
                     gen, excl, binder_dom))) return r;
            if (s->uring[i].perm117[j].used &&
                (r = ukx_armed_match100(
                     &s->uring[i].perm117[j].copy100,
                     gen, excl, binder_dom))) return r;
        }
    }
    return NULL;
}
static void ukx_armed_copy_release100(uk_kernel *k,
                                      uk_fd *slot) {
    uk_fd old = *slot;
    memset(slot, 0, sizeof(uk_fd));
    ukx_reg_slot_release99(k, &old);
}
static void ukx_armed_copy_set100(uk_kernel *k, uk_fd *dst,
                                  int32_t fd, uint32_t gen) {
    if (dst->used) ukx_armed_copy_release100(k, dst);
    if (fd >= 0 && fd < (int32_t)UK_NFD && gen &&
        k->fds[fd].used && k->fds[fd].gen == gen) {
        *dst = k->fds[fd];
        uk_fd_obj_ref(k, dst, 1);
    }
}
static void ukx_armed_clear_all100(uk_kernel *k, int idx) {
    uk_extra_state *s = uk_extra(k); int j;
    for (j = 0; j < 4; j++) {
        if (s->uring[idx].ms84[j].used) {
            s->uring[idx].ms84[j].used = 0;
            ukx_armed_copy_release100(k,
                &s->uring[idx].ms84[j].copy100);
        }
        if (s->uring[idx].poll87[j].used) {
            s->uring[idx].poll87[j].used = 0;
            ukx_armed_copy_release100(k,
                &s->uring[idx].poll87[j].copy100);
        }
        if (s->uring[idx].splice89[j].used) {
            s->uring[idx].splice89[j].used = 0;
            ukx_armed_copy_release100(k,
                &s->uring[idx].splice89[j].copy100);
            ukx_armed_copy_release100(k,
                &s->uring[idx].splice89[j].copy2_100);
        }
        if (s->uring[idx].wait96[j].used) {
            s->uring[idx].wait96[j].used = 0;
            ukx_armed_copy_release100(k,
                &s->uring[idx].wait96[j].copy100);
        }
        if (s->uring[idx].wait99[j].used) {
            s->uring[idx].wait99[j].used = 0;
            ukx_armed_copy_release100(k,
                &s->uring[idx].wait99[j].copy100);
        }
        if (s->uring[idx].conn100[j].used) {
            s->uring[idx].conn100[j].used = 0;
            ukx_armed_copy_release100(k,
                &s->uring[idx].conn100[j].copy100);
        }
        if (s->uring[idx].perm117[j].used) {
            s->uring[idx].perm117[j].used = 0;
            ukx_armed_copy_release100(k,
                &s->uring[idx].perm117[j].copy100);
        }
    }
}
/* syscall_fail phase97: FUTEX_WAKE(52) 武装唤醒单源 —
 * 扫全部环 wait96 武装表, FUTEX_WAIT(51) 同 addr 且
 * waiter mask(addr3) 与 wake mask 有交集者标记
 * sqe[62]=1; FUTEX_WAITV(53) 任一条目 uaddr 同址者
 * 标记 sqe[62]=条目索引+1 (waitv 无 mask 面, 全匹配)。
 * 已标记不重复计, 至多 nr 个 (环/槽序 FIFO), 返回
 * 标记数; 终局 CQE 由 enter 服务重执投递 (res0 /
 * waitv res=索引)。SQE WAKE 与 futex/futex2 wake
 * syscall 共用 (phase96 登记 WAKE 计数不含 SQE 武装
 * 者与 mask 选择性未建模两缺口收口)。sys_extra 未建
 * 无武装表, 不分配。只放行不变。 */
static __thread int ukx_futex_wake_suppress97;
/* syscall_fail phase149: 武装/wake 身份键单源 —
 * private 恒 mm 绑定 (kf=-1,ka=址,sh=0); shared
 * 文件共享映射 kf/ka 同 uk_futex_key, shared
 * 匿名映射 sh=1 kf=-1 ka=址 (跨进程继承同 VA
 * 匹配), shared 私有映射/栈 sh=0 mm 绑定。
 * 合成 VA 全宽折叠同 uk_futex。只放行不变。 */
static void ukx_armed_key149(uk_kernel *k, uint64_t addr,
                             int priv, int32_t *kf,
                             uint32_t *ka, uint8_t *sh) {
    uk_mmap_region *r;
    *kf = -1; *sh = 0;
    if (addr >= 0x100000000ull) {
        *ka = (uint32_t)addr ^
            (uint32_t)(addr >> 32) * 0x9e3779b1u;
        return;
    }
    *ka = (uint32_t)addr;
    if (priv) return;
    r = uk_region_at(k, (uint32_t)addr);
    if (!r || !r->shared) return;
    *sh = 1;
    if (r->file >= 0) {
        *kf = r->file;
        *ka = r->file_off + ((uint32_t)addr - r->addr);
    } else if (r->file == -3 && r->gen) {
        *kf = -(int32_t)(r->gen & 0x3fffffffu) - 2;
        *ka = r->file_off + ((uint32_t)addr - r->addr);
    }
}
/* syscall_fail phase154: 武装等待者与 fwait
 * 同址队列序统一 — 真内核 futex_q 同哈希队列
 * 按入队序, PI 配额内遭遇 -EINVAL (phase153),
 * plain/武装谁先入队谁先 wake/move。旧面
 * armed 恒先计 (wake) / fwait 后 (move): PI
 * 先 WAKE nr1 回 1 先唤武装者、plain 先 WAKE
 * nr1 唤武装者、armed 先 REQUEUE move plain
 * 全错序。武装时 seq154=++fwait_seq 与 fwait
 * 同源, wake/move 按 seq 逐个消费 (ukernel.c
 * 统一循环 peek 本表最早 seq)。只放行不变。 */
static int ukx_armed_slot_match154(uk_kernel *k, int ui,
        int wi, int32_t wkf, uint32_t wka, uint8_t wsh,
        int priv, uint64_t mask, int move154,
        int *entry154) {
    uk_extra_state *s = (uk_extra_state *)k->sys_extra;
    uint8_t *q;
    *entry154 = -1;
    if (!s || !s->uring[ui].used) return 0;
    q = s->uring[ui].wait96[wi].sqe;
    if (!s->uring[ui].wait96[wi].used || q[62]) return 0;
    if (q[0] == 51) {
        uint32_t qf148; uint64_t qm;
        memcpy(&qm, q + 48, 8);
        memcpy(&qf148, q + 28, 4);
        if (!!(qf148 & 0x80u) != !!priv) return 0;
        if (s->uring[ui].wait96[wi].kf149 != wkf ||
            s->uring[ui].wait96[wi].ka149 != wka ||
            s->uring[ui].wait96[wi].sh149 != wsh)
            return 0;
        if (wkf == -1 && !wsh &&
            s->uring[ui].wait96[wi].pid148 != uk_tls_pid)
            return 0;
        if (!move154 && !(qm & mask)) return 0;
        return 1;
    }
    if (q[0] == 53) {
        /* syscall_fail phase156: WAITV 多条目同址序
         * 钉版 — 槽 seq154 为唯一队列序 (条目不
         * 各自入队), 匹配逐条目 priv/key/pid 同源
         * 取首个命中条目索引; PI/plain 先后、错配
         * 条目、dup 条目 move、WAKE_OP 双址同槽
         * 只计一、456 wake/move 序均健康无缺陷
         * (phase156 门禁实证), 无行为改动。 */
        uint32_t qlen, ei;
        memcpy(&qlen, q + 24, 4);
        if (qlen > 128) return 0;
        for (ei = 0; ei < qlen; ei++) {
            if (!!(s->uring[ui].wait96[wi]
                       .wv_flags107[ei] & 0x80u) != !!priv)
                continue;
            if (s->uring[ui].wait96[wi].wv_kf149[ei] != wkf ||
                s->uring[ui].wait96[wi].wv_ka149[ei] != wka ||
                s->uring[ui].wait96[wi].wv_sh149[ei] != wsh)
                continue;
            if (wkf == -1 && !wsh &&
                s->uring[ui].wait96[wi].pid148 != uk_tls_pid)
                continue;
            *entry154 = (int)ei;
            return 1;
        }
    }
    return 0;
}
static uint64_t ukx_armed_peek154(uk_kernel *k,
        uint64_t addr, uint64_t mask, int priv,
        int move154) {
    uk_extra_state *s = (uk_extra_state *)k->sys_extra;
    int ui, wi, entry154;
    int32_t wkf; uint32_t wka; uint8_t wsh;
    uint64_t best = ~(uint64_t)0;
    if (!s || (!move154 && ukx_futex_wake_suppress97))
        return best;
    ukx_armed_key149(k, addr, priv, &wkf, &wka, &wsh);
    for (ui = 0; ui < UK_NURING; ui++)
        for (wi = 0; wi < 4; wi++)
            if (ukx_armed_slot_match154(k, ui, wi, wkf,
                    wka, wsh, priv, mask, move154,
                    &entry154) &&
                s->uring[ui].wait96[wi].seq154 < best)
                best = s->uring[ui].wait96[wi].seq154;
    return best;
}
static int ukx_futex_wake_armed97(uk_kernel *k, uint64_t addr,
                                  int nr, uint64_t mask, int priv) {
    /* phase97/148/149 匹配口径不变
     * (syscall_fail phase148 private/shared 分组,
     * phase155 复核
     * REQUEUE/WAKE_OP/WAITV 错配面), phase154
     * 改 seq 序逐个标记 (旧环/槽序)。 */
    uk_extra_state *s = (uk_extra_state *)k->sys_extra;
    int woken = 0;
    int32_t wkf149; uint32_t wka149; uint8_t wsh149;
    if (!s || nr <= 0 || ukx_futex_wake_suppress97) return 0;
    ukx_armed_key149(k, addr, priv, &wkf149, &wka149,
                     &wsh149);
    while (woken < nr) {
        int ui, wi, bui = -1, bwi = -1, entry154, bentry = -1;
        uint64_t best = ~(uint64_t)0;
        for (ui = 0; ui < UK_NURING; ui++)
            for (wi = 0; wi < 4; wi++)
                if (ukx_armed_slot_match154(k, ui, wi,
                        wkf149, wka149, wsh149, priv, mask,
                        0, &entry154) &&
                    s->uring[ui].wait96[wi].seq154 < best) {
                    best = s->uring[ui].wait96[wi].seq154;
                    bui = ui; bwi = wi; bentry = entry154;
                }
        if (bui < 0) break;
        s->uring[bui].wait96[bwi].sqe[62] =
            (uint8_t)(bentry >= 0 ? bentry + 1 : 1);
        woken++;
    }
    return woken;
}
/* syscall_fail phase98: REQUEUE move 武装等待者 —
 * FUTEX_WAIT(51) 武装者同 addr 者改记 addr2 (sqe
 * 副本 addr 面), 后续 wake 新址完成/旧址不完成,
 * 至多 nr 个 (环/槽序), 返回 moved 数。已 wake
 * 标记者不 move。sys_extra 未建不分配。
 * phase106: WAITV(53) 同 move — 条目 uaddr 在
 * guest 数组面不改写 (污染 guest 可见内存),
 * 同址条目全记槽内覆盖表 wv_addr106/moved106,
 * wake 按有效地址匹配回条目索引, 链式 move
 * (addr2 再 move) 同源; nr 配额逐等待者计,
 * 同等待者多条目同址只计一。只放行不变。 */
static int ukx_futex_requeue_armed98(uk_kernel *k, uint64_t addr,
                                     uint64_t addr2, int nr, int priv) {
    /* phase98/106/148/149 move 口径不变,
     * phase154 改 seq 序逐个 move。 */
    uk_extra_state *s = (uk_extra_state *)k->sys_extra;
    int moved = 0;
    int32_t wkf149, tkf149; uint32_t wka149, tka149;
    uint8_t wsh149, tsh149;
    if (!s || nr <= 0) return 0;
    ukx_armed_key149(k, addr, priv, &wkf149, &wka149,
                     &wsh149);
    ukx_armed_key149(k, addr2, priv, &tkf149, &tka149,
                     &tsh149);
    while (moved < nr) {
        int ui, wi, bui = -1, bwi = -1, entry154;
        uint64_t best = ~(uint64_t)0;
        uint8_t *q;
        for (ui = 0; ui < UK_NURING; ui++)
            for (wi = 0; wi < 4; wi++)
                if (ukx_armed_slot_match154(k, ui, wi,
                        wkf149, wka149, wsh149, priv,
                        ~(uint64_t)0, 1, &entry154) &&
                    s->uring[ui].wait96[wi].seq154 < best) {
                    best = s->uring[ui].wait96[wi].seq154;
                    bui = ui; bwi = wi;
                }
        if (bui < 0) break;
        q = s->uring[bui].wait96[bwi].sqe;
        if (q[0] == 51) {
            memcpy(q + 16, &addr2, 8);
            s->uring[bui].wait96[bwi].kf149 = tkf149;
            s->uring[bui].wait96[bwi].ka149 = tka149;
            s->uring[bui].wait96[bwi].sh149 = tsh149;
        } else {
            uint32_t qlen, ei;
            memcpy(&qlen, q + 24, 4);
            if (qlen > 128) qlen = 128;
            for (ei = 0; ei < qlen; ei++) {
                int e154;
                /* 逐条目同源匹配才 move (phase106) */
                if (!!(s->uring[bui].wait96[bwi]
                           .wv_flags107[ei] & 0x80u) != !!priv)
                    continue;
                if (s->uring[bui].wait96[bwi]
                        .wv_kf149[ei] != wkf149 ||
                    s->uring[bui].wait96[bwi]
                        .wv_ka149[ei] != wka149 ||
                    s->uring[bui].wait96[bwi]
                        .wv_sh149[ei] != wsh149)
                    continue;
                if (wkf149 == -1 && !wsh149 &&
                    s->uring[bui].wait96[bwi].pid148 !=
                        uk_tls_pid) continue;
                (void)e154;
                s->uring[bui].wait96[bwi].wv_addr106[ei] =
                    addr2;
                s->uring[bui].wait96[bwi].wv_moved106[ei] = 1;
                s->uring[bui].wait96[bwi].wv_kf149[ei] = tkf149;
                s->uring[bui].wait96[bwi].wv_ka149[ei] = tka149;
                s->uring[bui].wait96[bwi].wv_sh149[ei] = tsh149;
            }
        }
        moved++;
    }
    return moved;
}
/* SELinux 可执行机制 phase47: [addr,addr+len) 即将被解除/
 * 替换/截断/覆写时, 与之重叠的活等待区先快照 pin 内容
 * 并脱钩 (覆盖点须在内容清零前调用)。excl 区内的等待区
 * 不脱钩 (mremap 自搬移保留面/等待区 mmap 自搬移面随区
 * 平移, phase45/46 口径不变)。sys_extra 未建无等待区
 * 可查, 不分配。只放行, 不拒绝覆盖操作本身。 */
/* SELinux 可执行机制 phase77: 脱钩 pin 消费名单查询。 */
static int uk_wait_pin_detached77(const uint32_t *pids, int n,
                                  uint32_t pid) {
    int i;
    if (!pid) return 0;
    for (i = 0; i < n && i < 16; i++)
        if (pids[i] == pid) return 1;
    return 0;
}
/* SELinux 可执行机制 phase78: 脱钩 pin 消费判定单源
 * 改 per-proc 继承掩码 (uk_proc.wait_pin_mask78, 位=
 * 环槽): fork 整表复制继承无代际上界, pid 复用不
 * 误认; phase77 pid 名单只留账面登记不作判定。
 * 重注册/内核分配区接回恢复活面时清全部进程位,
 * 旧脱钩子孙不再读旧 pin。只放行不变。 */
static int uk_wait_pin_mask78(uk_kernel *k, int idx) {
    uk_proc *p;
    if (idx < 0 || idx >= 16) return 0;
    /* phase79: CLONE_VM sibling 线程消费按本线程所属
     * proc 判定 (uk_tls_pid, svc 入口按 gthr pid 置位),
     * mm_owner 并发切换面只作兜底; 脱钩子 leader 存活
     * 时 sibling enter 旧面读活面零区不读 pin。 */
    p = uk_tls_pid ? uk_proc_by_pid(k, uk_tls_pid) : NULL;
    if (p && (p->wait_pin_mask78 & (1u << idx))) return 1;
    p = uk_proc_by_pid(k, k->mm_owner);
    return p && (p->wait_pin_mask78 & (1u << idx));
}
static void uk_wait_pin_clear78(uk_kernel *k, int idx) {
    int i;
    if (idx < 0 || idx >= 16) return;
    for (i = 0; i < UK_NPROC; i++)
        k->procs[i].wait_pin_mask78 &= ~(1u << idx);
}
static void uk_wait_region_cover_mem(uk_kernel *k,
                                     const uint8_t *mem,
                                     uint32_t addr, uint32_t len,
                                     uint32_t excl,
                                     uint32_t excl_len) {
    uk_extra_state *s = (uk_extra_state *)k->sys_extra;
    int ui;
    if (!s || !len) return;
    for (ui = 0; ui < UK_NURING; ui++) {
        uint32_t wr, ws;
        if (!s->uring[ui].used ||
            s->uring[ui].wait_region_detached) continue;
        /* phase79: 脱钩 pin 消费 proc (含 CLONE_VM sibling
         * 所属 proc) 内 mmap/munmap 等覆盖等待区址时不
         * 重快照: 其 mm 等待区已是 DONTFORK 空洞/清零
         * 面, 重快照以零区覆写 pin 并置全局 detached,
         * sibling enter 读零 pin 回 0、父活面亦被串扰。
         * pin 已是该 proc 权威快照, 跳过。只放行不变。 */
        if (uk_wait_pin_mask78(k, ui)) continue;
        wr = s->uring[ui].wait_region;
        ws = s->uring[ui].wait_region_size;
        if (!ws || ws > 4096) continue;
        if (wr >= addr + len || addr >= wr + ws) continue;
        if (excl_len && wr < excl + excl_len &&
            excl < wr + ws) continue;
        memcpy(s->uring[ui].wait_region_pin, mem + wr, ws);
        s->uring[ui].wait_region_detached = 1;
    }
}
static void uk_wait_region_cover(uk_kernel *k, uint32_t addr,
                                 uint32_t len, uint32_t excl,
                                 uint32_t excl_len) {
    uk_wait_region_cover_mem(k, k->mem, addr, len, excl,
                             excl_len);
}
/* SELinux 可执行机制 phase48: execve 成功换 mm 时全部活
 * 等待区自旧 mm 快照 pin 并脱钩 (旧 mm 解除, pin 页
 * 内容不随新镜像同址内容变; 继承环 fd 的 EXT_ARG 读
 * pin)。须在 exec 成功点调用 (失败旧程序继续, 活面
 * 不误脱钩), mem 为旧 mm 内容。只放行不变。 */
static void uk_wait_region_cover_all(uk_kernel *k,
                                     const uint8_t *mem) {
    uk_wait_region_cover_mem(k, mem, 0, UK_MEM, 0, 0);
}
/* init-boot phase13: inotify watch / fanotify mark 占用
 * automount idle 卸载 (ukernel.c uk_automount_busy 前置
 * 声明): fsnotify mark 持有 inode 引用, 进程无文件 fd
 * 亦钉住挂载 (同真 umount EBUSY)。watch/mark 存 memfs
 * 路径 (root_prefix 展开形): 路径在挂载点下即忙, 或
 * 同路径 memfs 条目盖本挂载内容身份亦忙 (展开形与
 * guest 形不一致时靠盖章对账, 同 busy_one fd 面)。
 * sys_extra 未建不分配 (无 watch 可查)。 */
static int uk_extra_watch_path_busy(uk_kernel *k,
                                    const uk_mount *m,
                                    const char *path) {
    size_t gl = strlen(m->guest);
    uint32_t cid = m->mnt_id ? m->mnt_id : m->seq;
    int fi;
    if (!path[0]) return 0;
    if (uk_path_under_mount(path, m->guest, gl)) return 1;
    for (fi = 0; fi < UK_NFILE; fi++)
        if (k->files[fi].used && k->files[fi].mnt_id == cid &&
            !strcmp(k->files[fi].path, path))
            return 1;
    return 0;
}
static const char *uk_extra_watch_busy(uk_kernel *k,
                                       const uk_mount *m) {
    uk_extra_state *s = (uk_extra_state *)k->sys_extra;
    int i, w;
    if (!s) return NULL;
    for (i = 0; i < UK_NINOTIFY; i++) {
        if (!s->inotify[i].used) continue;
        for (w = 0; w < UK_NWATCH; w++)
            if (s->inotify[i].watch[w].wd &&
                uk_extra_watch_path_busy(
                    k, m, s->inotify[i].watch[w].path))
                return "inotify";
    }
    for (i = 0; i < UK_NFAN; i++) {
        if (!s->fan[i].used) continue;
        for (w = 0; w < UK_NMARK; w++)
            if (s->fan[i].mark[w].used &&
                uk_extra_watch_path_busy(
                    k, m, s->fan[i].mark[w].path))
                return "fanotify";
    }
    return NULL;
}
/* phase31: xattr 堆表随状态一同回收 (teardown/k_zero)。 */
static void uk_extra_state_free(void *p) {
    uk_extra_state *s = (uk_extra_state *)p;
    if (!s) return;
    free(s->xattr); s->xattr = NULL; s->xattr_cap = 0;
    free(s);
}
static const char *uk_extra_hostname(uk_kernel *k) {
    return uk_extra(k)->hostname;
}
static const char *uk_extra_domainname(uk_kernel *k) {
    return uk_extra(k)->domainname;
}
/* Seltran 适配: --distro ubuntu2404 时 uname -r 与 Ubuntu 24.04 LTS 对齐 */
static const char *uk_distro_uname_rel(const char *distro) {
    if (!distro || !distro[0]) return NULL;
    if (!strcmp(distro, "ubuntu2404")) return "6.8.0-31-generic";
    return NULL;
}
/* DIRECT-EXEC-INIT24: /proc/<pid>/personality 读面与
 * personality(92) 同存储单源 (px 表); 只查不建槽, 未设置
 * 进程回 0 (PER_LINUX), 不因读面耗 px 槽。 */
static int uk_extra_personality(uk_kernel *k, uint32_t pid) {
    uk_extra_state *s = uk_extra(k); int i;
    for (i = 0; i < UK_NPROC; i++)
        if (s->px[i].used && s->px[i].pid == pid)
            return s->px[i].personality;
    return 0;
}
/* DIRECT-EXEC-INIT45/47: secureexec exec 清
 * PER_CLEAR_ON_SETID 四位 (READ_IMPLIES_EXEC|
 * ADDR_NO_RANDOMIZE|ADDR_COMPAT_LAYOUT|MMAP_PAGE_ZERO =
 * 0x740000, 真内核 setup_new_exec 口径), 其余位保留。
 * INIT47 宿主探针修正判定: secureexec 只在结果 euid/egid
 * 与旧值不同 (bprm_filluid) 或文件能力抬升 permitted 时
 * 置位; setuid 同属主/setgid 同组/uid!=euid plain exec
 * 均不清位 (uid!=euid 只影响 AT_SECURE/dumpable)。
 * READ_IMPLIES_EXEC 每 exec 由最终 ELF PT_GNU_STACK 重算
 * (elf_read_implies_exec: 缺失或可执行栈置位, RW 栈清位),
 * plain exec 亦然。无槽且须置 RIE 时建槽; restore 供
 * exec load 失败回滚 (槽新建回滚后值 0 同旧面)。 */
static int ukx_px(uk_kernel *k, uint32_t pid); /* INIT47 前置 */
static void uk_extra_personality_exec(uk_kernel *k,
                                      uint32_t pid, int secure,
                                      int rie) {
    uk_extra_state *s = uk_extra(k); int i;
    for (i = 0; i < UK_NPROC; i++)
        if (s->px[i].used && s->px[i].pid == pid) {
            if (secure) s->px[i].personality &= ~0x740000;
            if (rie) s->px[i].personality |= 0x400000;
            else s->px[i].personality &= ~0x400000;
            return;
        }
    if (rie) {
        i = ukx_px(k, pid);
        if (i >= 0) s->px[i].personality |= 0x400000;
    }
}
static void uk_extra_personality_restore(uk_kernel *k,
                                         uint32_t pid, int v) {
    uk_extra_state *s = uk_extra(k); int i;
    for (i = 0; i < UK_NPROC; i++)
        if (s->px[i].used && s->px[i].pid == pid) {
            s->px[i].personality = v;
            return;
        }
}
/* DIRECT-EXEC-INIT25: /proc/<pid>/oom_score_adj 存储单源
 * (px 表 per-pid); 读只查不建槽, 未设置回 0 (真内核缺省);
 * 写建槽存值, 槽满回 -1 由写面回 ENOSPC 不假成功。 */
static int uk_extra_oom_score_adj(uk_kernel *k, uint32_t pid) {
    uk_extra_state *s = uk_extra(k); int i;
    for (i = 0; i < UK_NPROC; i++)
        if (s->px[i].used && s->px[i].pid == pid)
            return s->px[i].oom_score_adj;
    return 0;
}
static int ukx_px(uk_kernel *k, uint32_t pid);
static int uk_extra_set_oom_score_adj(uk_kernel *k, uint32_t pid,
                                      int v) {
    int pi = ukx_px(k, pid);
    if (pi < 0) return -1;
    uk_extra(k)->px[pi].oom_score_adj = v;
    return 0;
}
/* DIRECT-EXEC-INIT26: /proc/<pid>/{loginuid,sessionid}
 * 存储单源 (px 表 per-pid); 读只查不建槽, 未设置回
 * 4294967295 (真内核 AUDIT_UID_UNSET/AUDIT_SID_UNSET);
 * 首次设置 loginuid 时 sessionid 由全局计数分配 (真内核
 * audit_set_loginuid 语义), 改值不换 sessionid; 写建槽,
 * 槽满回 -1 由写面回 ENOSPC 不假成功。 */
static uint32_t uk_extra_loginuid(uk_kernel *k, uint32_t pid) {
    uk_extra_state *s = uk_extra(k); int i;
    for (i = 0; i < UK_NPROC; i++)
        if (s->px[i].used && s->px[i].pid == pid &&
            s->px[i].loginuid_set)
            return s->px[i].loginuid;
    return 0xffffffffu;
}
static uint32_t uk_extra_sessionid(uk_kernel *k, uint32_t pid) {
    uk_extra_state *s = uk_extra(k); int i;
    for (i = 0; i < UK_NPROC; i++)
        if (s->px[i].used && s->px[i].pid == pid &&
            s->px[i].loginuid_set)
            return s->px[i].sessionid;
    return 0xffffffffu;
}
static int uk_extra_set_loginuid(uk_kernel *k, uint32_t pid,
                                 uint32_t v) {
    uk_extra_state *s = uk_extra(k);
    int pi = ukx_px(k, pid);
    if (pi < 0) return -1;
    if (!s->px[pi].loginuid_set) {
        uint32_t sid = ++s->audit_session_next;
        if (!sid || sid == 0xffffffffu)
            sid = s->audit_session_next = 1;
        s->px[pi].sessionid = sid;
    }
    s->px[pi].loginuid = v;
    s->px[pi].loginuid_set = 1;
    return 0;
}
/* DIRECT-EXEC-INIT27: /proc/<pid>/io 记账与生成。
 * read/write 家族 (63..70: read/write/readv/writev/pread64/
 * pwrite64/preadv/pwritev) 经 uk_sys 包装统一记账: syscr/
 * syscw 记调用次 (含失败, 同真内核 inc_syscr 口径在入口),
 * rchar/wchar 记正返回字节; fd 为普通文件 (memfs FILE
 * 普通形/HOSTFILE) 时另记 read_bytes/write_bytes 块层
 * 字节, 管道/终端/socket/设备不记; cancelled 恒 0
 * (无截断回滚模型, 登记)。recv/send 家族未记账登记。
 * 读只查不建槽回零; 记账写建槽, 槽满静默不记不假成功
 * (计数面非数据面)。 */
static void uk_extra_io_account(uk_kernel *k, uint32_t nr,
                                int32_t ret, uint32_t fd) {
    int is_read, pi, regular = 0;
    uk_extra_state *s;
    if (nr < 63 || nr > 70) return;
    is_read = (nr == 63 || nr == 65 || nr == 67 || nr == 69);
    if (fd < UK_NFD && k->fds[fd].used) {
        if (k->fds[fd].kind == UK_FD_HOSTFILE) regular = 1;
        else if (k->fds[fd].kind == UK_FD_FILE &&
                 k->fds[fd].file < UK_NFILE &&
                 ((k->files[k->fds[fd].file].mode & 0170000u) ==
                      0100000u ||
                  !(k->files[k->fds[fd].file].mode & 0170000u)))
            regular = 1; /* memfs 新文件 mode 可无类型位 */
    }
    pi = ukx_px(k, k->cur_pid);
    if (pi < 0) return;
    s = uk_extra(k);
    if (is_read) {
        s->px[pi].io_syscr++;
        if (ret > 0) {
            s->px[pi].io_rchar += (uint64_t)ret;
            if (regular)
                s->px[pi].io_read_bytes += (uint64_t)ret;
        }
    } else {
        s->px[pi].io_syscw++;
        if (ret > 0) {
            s->px[pi].io_wchar += (uint64_t)ret;
            if (regular)
                s->px[pi].io_write_bytes += (uint64_t)ret;
        }
    }
}
static int uk_extra_io_gen(uk_kernel *k, uint32_t pid,
                           char *out, size_t cap) {
    uk_extra_state *s = uk_extra(k); int i;
    uint64_t v[6] = {0, 0, 0, 0, 0, 0};
    for (i = 0; i < UK_NPROC; i++)
        if (s->px[i].used && s->px[i].pid == pid) {
            v[0] = s->px[i].io_rchar; v[1] = s->px[i].io_wchar;
            v[2] = s->px[i].io_syscr; v[3] = s->px[i].io_syscw;
            v[4] = s->px[i].io_read_bytes;
            v[5] = s->px[i].io_write_bytes;
            break;
        }
    return snprintf(out, cap,
        "rchar: %llu\nwchar: %llu\nsyscr: %llu\nsyscw: %llu\n"
        "read_bytes: %llu\nwrite_bytes: %llu\n"
        "cancelled_write_bytes: 0\n",
        (unsigned long long)v[0], (unsigned long long)v[1],
        (unsigned long long)v[2], (unsigned long long)v[3],
        (unsigned long long)v[4], (unsigned long long)v[5]);
}
/* DIRECT-EXEC-INIT28: /proc/<pid>/syscall 当前 syscall 快照。
 * uk_sys 包装最外层入口登记 (nr/args 全宽取 svc 快照面,
 * sp/pc 取 guest ctx), 出口清有效位: 读 self 时正处 read
 * 内回真 nr/args/sp/pc, 读运行/等待中进程回 -1 全零形同
 * 真内核不在 syscall 面。嵌套 uk_sys 不覆盖外层登记。
 * 读只查不建槽; 登记写建槽, 槽满静默不记 (观测面非
 * 数据面)。x86 翻译面经同一包装登记 arm64 形 nr, 原生
 * 号面未专项登记。 */
/* 嵌套 uk_sys 保存/恢复栈: execve 等路径可能不经 uk_sys
 * 出口返回 (线程切换), 深度计数会卡死使后续登记全跳过
 * (首版实测 self 恒 execve 221 陈旧形); 故每入口必覆盖
 * 登记, 出口恢复上一帧, 栈满丢弃陈旧帧。 */
static __thread struct { uint32_t pid; int valid; int32_t nr;
    uint64_t args[6], sp, pc; } uk_sc_stack[16];
static __thread int uk_sc_depth;
static void uk_extra_sc_enter(uk_kernel *k, uint32_t nr,
                              const uint64_t args[6],
                              uint64_t sp, uint64_t pc) {
    int pi = ukx_px(k, k->cur_pid), i;
    uk_extra_state *s;
    if (uk_sc_depth >= 16) uk_sc_depth = 0; /* 陈旧帧丢弃 */
    if (pi < 0) { uk_sc_stack[uk_sc_depth].pid = 0;
                  uk_sc_stack[uk_sc_depth].valid = 0;
                  uk_sc_depth++; return; }
    s = uk_extra(k);
    uk_sc_stack[uk_sc_depth].pid = k->cur_pid;
    uk_sc_stack[uk_sc_depth].valid = s->px[pi].sc_valid;
    uk_sc_stack[uk_sc_depth].nr = s->px[pi].sc_nr;
    for (i = 0; i < 6; i++)
        uk_sc_stack[uk_sc_depth].args[i] = s->px[pi].sc_args[i];
    uk_sc_stack[uk_sc_depth].sp = s->px[pi].sc_sp;
    uk_sc_stack[uk_sc_depth].pc = s->px[pi].sc_pc;
    uk_sc_depth++;
    s->px[pi].sc_valid = 1;
    s->px[pi].sc_nr = (int32_t)nr;
    for (i = 0; i < 6; i++) s->px[pi].sc_args[i] = args[i];
    s->px[pi].sc_sp = sp;
    s->px[pi].sc_pc = pc;
}
static void uk_extra_sc_exit(uk_kernel *k) {
    uk_extra_state *s = uk_extra(k); int i;
    if (uk_sc_depth <= 0) return;
    uk_sc_depth--;
    if (!uk_sc_stack[uk_sc_depth].pid) return;
    for (i = 0; i < UK_NPROC; i++)
        if (s->px[i].used &&
            s->px[i].pid == uk_sc_stack[uk_sc_depth].pid) {
            int j;
            s->px[i].sc_valid = uk_sc_stack[uk_sc_depth].valid;
            s->px[i].sc_nr = uk_sc_stack[uk_sc_depth].nr;
            for (j = 0; j < 6; j++)
                s->px[i].sc_args[j] =
                    uk_sc_stack[uk_sc_depth].args[j];
            s->px[i].sc_sp = uk_sc_stack[uk_sc_depth].sp;
            s->px[i].sc_pc = uk_sc_stack[uk_sc_depth].pc;
        }
}
static int uk_extra_sc_gen(uk_kernel *k, uint32_t pid,
                           char *out, size_t cap) {
    uk_extra_state *s = uk_extra(k); int i;
    for (i = 0; i < UK_NPROC; i++)
        if (s->px[i].used && s->px[i].pid == pid &&
            s->px[i].sc_valid)
            return snprintf(out, cap,
                "%d 0x%llx 0x%llx 0x%llx 0x%llx 0x%llx 0x%llx "
                "0x%llx 0x%llx\n", s->px[i].sc_nr,
                (unsigned long long)s->px[i].sc_args[0],
                (unsigned long long)s->px[i].sc_args[1],
                (unsigned long long)s->px[i].sc_args[2],
                (unsigned long long)s->px[i].sc_args[3],
                (unsigned long long)s->px[i].sc_args[4],
                (unsigned long long)s->px[i].sc_args[5],
                (unsigned long long)s->px[i].sc_sp,
                (unsigned long long)s->px[i].sc_pc);
    return snprintf(out, cap,
        "-1 0x0 0x0 0x0 0x0 0x0 0x0 0x0 0x0\n");
}
/* DIRECT-EXEC-INIT31: /proc/<pid>/sched 生成 (Linux 形
 * "comm (tid, #threads: N)" + 分隔线 + 键值行)。policy/
 * prio/se.load.weight 与 px 表 sched_policy/sched_prio/
 * nice 单源 (sched_setscheduler/setpriority 同存储):
 * OTHER/BATCH/IDLE prio=120+nice, FIFO/RR prio=
 * 99-sched_prio, DEADLINE prio=-1; weight=prio_to_weight
 * [nice+20]<<10 同真内核 nice0=1048576。运行统计
 * (exec_start/vruntime/sum_exec_runtime/nr_switches/
 * avg) 无调度器记账模型恒 0 登记, 不冒充真值; uclamp
 * 与 px util_min/max 单源 (INIT34 写面, 缺省 0/1024,
 * effective 无 cgroup 叠加登记同值)。读只查不建槽。
 * sim=1 模拟 PID1 面。 */
static int uk_extra_sched_gen(uk_kernel *k, uint32_t pid,
                              const char *comm, uint32_t tid_view,
                              int nthreads, int sim,
                              char *out, size_t cap) {
    static const int prio_to_weight[40] = {
        88761, 71755, 56483, 46273, 36291, 29154, 23254,
        18705, 14949, 11916, 9548, 7620, 6100, 4904, 3906,
        3121, 2501, 1991, 1586, 1277, 1024, 820, 655, 526,
        423, 335, 272, 215, 172, 137, 110, 87, 70, 56, 45,
        36, 29, 23, 18, 15 };
    int policy = 0, sched_prio = 0, nice = 0, prio, i;
    uint32_t util_min = 0, util_max = 1024; /* INIT34 */
    if (!sim) {
        uk_extra_state *s = uk_extra(k);
        for (i = 0; i < UK_NPROC; i++)
            if (s->px[i].used && s->px[i].pid == pid) {
                policy = s->px[i].sched_policy;
                sched_prio = s->px[i].sched_prio;
                nice = s->px[i].nice;
                util_min = s->px[i].util_min;
                util_max = s->px[i].util_max;
                break;
            }
    }
    if (nice < -20) nice = -20;
    if (nice > 19) nice = 19;
    if (policy == 1 || policy == 2) prio = 99 - sched_prio;
    else if (policy == 6) prio = -1;
    else prio = 120 + nice;
    return snprintf(out, cap,
        "%s (%u, #threads: %d)\n"
        "-------------------------------------------------------------------\n"
        "se.exec_start                                : %20s\n"
        "se.vruntime                                  : %20s\n"
        "se.sum_exec_runtime                          : %20s\n"
        "se.nr_migrations                             : %20d\n"
        "nr_switches                                  : %20d\n"
        "nr_voluntary_switches                        : %20d\n"
        "nr_involuntary_switches                      : %20d\n"
        "se.load.weight                               : %20d\n"
        "se.avg.load_sum                              : %20d\n"
        "se.avg.runnable_sum                          : %20d\n"
        "se.avg.util_sum                              : %20d\n"
        "se.avg.load_avg                              : %20d\n"
        "se.avg.runnable_avg                          : %20d\n"
        "se.avg.util_avg                              : %20d\n"
        "se.avg.last_update_time                      : %20d\n"
        "se.avg.util_est                              : %20d\n"
        "uclamp.min                                   : %20d\n"
        "uclamp.max                                   : %20d\n"
        "effective uclamp.min                         : %20d\n"
        "effective uclamp.max                         : %20d\n"
        "policy                                       : %20d\n"
        "prio                                         : %20d\n",
        comm, tid_view, nthreads,
        "0.000000", "0.000000", "0.000000", 0, 0, 0, 0,
        prio_to_weight[nice + 20] << 10,
        0, 0, 0, 0, 0, 0, 0, 0,
        (int)util_min, (int)util_max,
        (int)util_min, (int)util_max,
        policy, prio);
}
/* DIRECT-EXEC-INIT32: /proc/<pid>/schedstat 生成 (Linux
 * proc_pid_schedstat 单行三字段: cpu_time_ns
 * runqueue_wait_ns timeslices)。与 INIT31 sched 运行计数
 * 同零模型: 无调度器记账恒 0 登记, 不冒充真值。 */
static int uk_extra_schedstat_gen(char *out, size_t cap) {
    return snprintf(out, cap, "0 0 0\n");
}
/* DIRECT-EXEC-INIT33: 全局 /proc/schedstat 生成 (Linux 形
 * version/timestamp/cpuN/domainN, 宿主实测钉版: version 17,
 * cpu 行九字段, domain0 MC f 行四十五字段)。计数与 INIT32
 * per-pid 面同零模型: 无调度器记账恒 0 登记, 不冒充真值;
 * timestamp 为 guest 单调毫秒模型值; CPU 数与 /proc/stat、
 * cpuinfo 同源 uk_guest_cpus。 */
static int uk_extra_schedstat_global_gen(char *out, size_t cap) {
    struct timespec ts; unsigned ci; int n;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    n = snprintf(out, cap, "version 17\ntimestamp %lld\n",
                 (long long)ts.tv_sec * 1000 + ts.tv_nsec / 1000000);
    for (ci = 0; ci < uk_guest_cpus && n > 0 && (size_t)n < cap; ci++) {
        int j;
        n += snprintf(out + n, cap - (size_t)n, "cpu%u", ci);
        for (j = 0; j < 9 && n > 0 && (size_t)n < cap; j++)
            n += snprintf(out + n, cap - (size_t)n, " 0");
        if (n > 0 && (size_t)n < cap)
            n += snprintf(out + n, cap - (size_t)n,
                          "\ndomain0 MC f");
        for (j = 0; j < 45 && n > 0 && (size_t)n < cap; j++)
            n += snprintf(out + n, cap - (size_t)n, " 0");
        if (n > 0 && (size_t)n < cap)
            n += snprintf(out + n, cap - (size_t)n, "\n");
    }
    return n;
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
    s->px[free_i].util_max = 1024; /* DIRECT-EXEC-INIT34 */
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
        /* syscall_fail phase119: 目标 reap 后进程表无此
         * pid, 真内核 Pid/NSpid 均 -1 (zombie 未 reap
         * 仍显 pid); 旧面回落存值显旧 pid。 */
        int32_t vp = q ? (int32_t)uk_view_pid(q) : -1;
        return snprintf(out, cap, "Pid:\t%d\nNSpid:\t%d\n", vp, vp);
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
                /* syscall_fail phase119: fdinfo mask 只显
                 * 事件位 ALL|EXCL_UNLINK|ONESHOT, 控制位
                 * (ONLYDIR/DONT_FOLLOW/IGNORED/MASK_ADD/
                 * MASK_CREATE/ISDIR/UNMOUNT/Q_OVERFLOW)
                 * 宿主逐位实测剥除; 存值不动 (ONESHOT
                 * 移除判定仍认原 mask)。 */
                s->inotify[f->obj].watch[w].mask & 0x84000fffu);
        }
        return n;
    }
    return 0;
}
/* 目录判定: memfs 条目 mode 为目录, 或有子路径条目 (隐式目录),
 * 或宿主下层为目录 (glibc/gcc 第三轮: terminal rootfs 的
 * /tmp、/root 只在下层时误判非目录, inotify 目录 watch
 * CREATE 永不投递)。下层子项快照仍只收 memfs 子项:
 * 下层既有子项的删除/修改差分未建模登记, 新建文件入
 * memfs 后 CREATE 可投递。 */
static int ukx_path_is_dir(uk_kernel *k, const char *path) {
    int32_t fi = uk_file_find(k, path); uint32_t i; size_t pl;
    if (fi >= 0 && (k->files[fi].mode & 0170000u) == 0040000u) return 1;
    pl = strlen(path);
    for (i = 0; i < UK_NFILE; i++) {
        if (!k->files[i].used) continue;
        /* fuzz phase5: 根 "/" (及尾斜杠形) 子项紧随其后,
         * 旧面 path[pl]=='/' 对根恒假, 根目录子项永不认 */
        if (!strncmp(k->files[i].path, path, pl) &&
            ((pl && path[pl - 1] == '/' && k->files[i].path[pl]) ||
             (k->files[i].path[pl] == '/' && k->files[i].path[pl + 1])))
            return 1;
    }
    /* fuzz phase5: 合成目录 (/, /tmp, /proc 等 stat 为目录)
     * 此前 is_dir 恒假, 目录 watch 子项差分永不投递
     * (watch "." 建文件 read EAGAIN, QEMU 回 CREATE)。
     * mpath 含 root_prefix 时剥回 guest 形同 lower 面。 */
    { uk_proc *p = uk_cur_proc(k); size_t rl = strlen(p->root_prefix);
      const char *guest = path;
      if (rl > 1 && !strncmp(path, p->root_prefix, rl) &&
          (path[rl] == '/' || !path[rl]))
          guest = path[rl] ? path + rl : "/";
      if (uk_is_dir_guest(k, guest)) return 1; }
    return uk_persist_lower_is_dir(k, path);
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
    for (i = 0; i < s->xattr_cap; i++) {
        uint32_t j;
        if (!s->xattr[i].used || s->xattr[i].name[0] == '\001' ||
            strcmp(s->xattr[i].path, mpath))
            continue; /* phase63 内部基线名不落盘/不入指纹 */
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
        /* fuzz phase5: 根 "/" 子项为 "/name", 旧面前缀后须
         * 再见 '/' 使根目录 watch CREATE/DELETE 永不投递 */
        if (strncmp(k->files[i].path, path, pl)) continue;
        if (pl && path[pl - 1] == '/')
            rest = k->files[i].path + pl;
        else if (k->files[i].path[pl] == '/')
            rest = k->files[i].path + pl + 1;
        else continue;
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
/* CVE phase107: IN_MOVE_SELF 跟随。被监视路径消失
 * (或已被同名新 inode 占用) 时按 ident106 身份在
 * 可见条目中找同 inode 的新路径: 找到 = rename
 * 移走, watch 跟随新路径报 IN_MOVE_SELF 不摘除;
 * 找不到 (真删/rename 覆盖销毁) 才 DELETE_SELF。
 * 隐藏条目 (\\001 ukunlinked/ukshadow、O_TMPFILE
 * 匿名) 不算可见新路径, 防已删 inode 被误认移走。
 * 硬链余名与 rename 目标在快照面不可分, 删一硬
 * 链名同报 MOVE_SELF 跟随余名 (登记)。 */
static int32_t ukx_inotify_move107(uk_kernel *k, uint32_t ident,
                                   const char *old_path) {
    uint32_t i;
    if (!ident) return -1;
    for (i = 0; i < UK_NFILE; i++) {
        if (!k->files[i].used) continue;
        if (k->files[i].path[0] == '\001') continue;
        if (strstr(k->files[i].path, "/.uk-tmpfile-")) continue;
        if (!strcmp(k->files[i].path, old_path)) continue;
        if ((k->files[i].link_grp ? k->files[i].link_grp
                                  : k->files[i].gen) == ident)
            return (int32_t)i;
    }
    return -1;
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
        int moved107 = 0; /* CVE phase107 */
        if (!s->inotify[idx].watch[w].wd) continue;
        fi = uk_file_find(k, s->inotify[idx].watch[w].path);
        exists = fi >= 0;
        /* CVE phase107: 路径消失或同名换 inode 时先按
         * 身份找移走后的新路径, 找到则 watch 跟随
         * (目录 watch 子项快照名不变, 按新路径差分)。 */
        if (s->inotify[idx].watch[w].exists &&
            s->inotify[idx].watch[w].ident106 &&
            (!exists ||
             (k->files[fi].link_grp ? k->files[fi].link_grp
                                    : k->files[fi].gen) !=
                 s->inotify[idx].watch[w].ident106)) {
            int32_t cand107 = ukx_inotify_move107(
                k, s->inotify[idx].watch[w].ident106,
                s->inotify[idx].watch[w].path);
            if (cand107 >= 0) {
                snprintf(s->inotify[idx].watch[w].path,
                         sizeof(s->inotify[idx].watch[w].path),
                         "%s", k->files[cand107].path);
                fi = cand107; exists = 1; moved107 = 1;
            }
        }
        if (exists) {
            len = k->files[fi].len; mode = k->files[fi].mode;
            mt = k->files[fi].mtime_ns;
            mg = k->files[fi].mod_gen; ag = k->files[fi].attr_gen;
            xfp = ukx_xattr_fp(k, s->inotify[idx].watch[w].path, fi);
        }
        /* CVE phase106: watch 身份判定。路径仍在但
         * 身份 (link_grp/gen) 已换 = rename 覆盖/删后
         * 重建在扫描间隔内完成, 被监视 inode 已删:
         * DELETE_SELF+摘 watch, 不跟随同名新 inode
         * 报 MODIFY。ident106=0 (下层/未钉版) 不判。
         * CVE phase107: 已跟随移走面报 IN_MOVE_SELF
         * (0x800, 受 mask 门; 跟随本身不依赖 mask),
         * 同间隔内容/属性差分照常合并 MODIFY/ATTRIB。 */
        if (moved107) ev |= 0x800;
        if (exists && s->inotify[idx].watch[w].exists &&
            s->inotify[idx].watch[w].ident106 &&
            (k->files[fi].link_grp ? k->files[fi].link_grp
                                   : k->files[fi].gen) !=
                s->inotify[idx].watch[w].ident106)
            ev |= 0x400;
        else if (s->inotify[idx].watch[w].exists && !exists)
            ev |= 0x400; /* IN_DELETE_SELF (CVE phase105:
                          * 目录 watch 同面) */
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
        /* CVE phase105: 被监视对象已删 (DELETE_SELF)
         * 后 watch 必须摘除并投 IN_IGNORED (真内核
         * 口径, IGNORED 不受 mask 门)。旧面 watch
         * 按路径常驻: 同名重建新文件续报 CREATE/
         * MODIFY 到旧 wd, 监视身份串到新 inode。 */
        if (ev & 0x400u) {
            ukx_inotify_push(k, idx,
                             s->inotify[idx].watch[w].wd,
                             0x8000, 0, "");
            s->inotify[idx].watch[w].wd = 0;
            s->inotify[idx].watch[w].nchild = 0;
            ukx_child_free(&s->inotify[idx].watch[w].child,
                           &s->inotify[idx].watch[w].child_cap);
            continue;
        }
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
        if (exists && !s->inotify[idx].watch[w].ident106)
            s->inotify[idx].watch[w].ident106 =
                k->files[fi].link_grp ? k->files[fi].link_grp
                                      : k->files[fi].gen;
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
    /* SELinux phase91: extra 空面首坏序 (宿主实测空
     * timerfd/signalfd/inotify 非阻塞首坏/部分坏回
     * EAGAIN, 过小 n 先 EINVAL; 有数据部分坏回记录,
     * 首坏 EFAULT 且消费, timer straddle 好前缀短
     * 计数)。入口整查改 good91 分面判。只放行。 */
    uint32_t good91 = uk_good_prefix88(k, buf, n, 2);
    switch (f->kind) {
    case UK_FD_TIMERFD: {
        uint64_t c = ukx_timerfd_count(s, f->obj); uint8_t v[8];
        uint32_t w91;
        if (n < 8) return -UK_EINVAL;
        if (!c) return (f->flags & 0x800u) ? -UK_EAGAIN : -UK_EAGAIN;
        s->timerfds[f->obj].expirations = 0; /* phase91 消费 */
        if (!good91) return -UK_EFAULT;
        w91 = good91 < 8 ? good91 : 8;
        ukx_put64(v, 0, c);
        if (vm_write(k, buf, v, w91)) return -UK_EFAULT;
        return (int32_t)w91; }
    case UK_FD_SIGNALFD: {
        uk_proc *p = uk_cur_proc(k); int sig;
        uint8_t v[128];
        if (n < 128) return -UK_EINVAL;
        if (f->obj < 0 || f->obj >= UK_NSIGNALFD || !s->signalfds[f->obj].used)
            return -UK_EBADF;
        for (sig = 1; sig <= 64; sig++) {
            uint64_t bit = 1ull << (sig - 1);
            { uint64_t *own = uk_own_pending(k, p); /* lk53 */
              int in_own = own && (*own & bit);
              int in_proc = (p->pending & bit) &&
                  (!p->pending_target[sig] ||
                   p->pending_target[sig] == uk_tls_tid);
            if ((in_proc || in_own) &&
                (s->signalfds[f->obj].mask & bit)) {
                if (in_own) *own &= ~bit;
                else { p->pending &= ~bit;
                       p->pending_target[sig] = 0; }
                memset(v, 0, sizeof(v));
                uk_put32(v, 0, (uint32_t)sig);
                uk_put32(v, 8, (uint32_t)p->sig_sender_pid[sig]);
                uk_put32(v, 12, (uint32_t)p->sig_sender_uid[sig]);
                /* phase91: 记录面好前缀不足 128 整面
                 * EFAULT 且已消费 (宿主 straddle 实测) */
                if (good91 < 128) return -UK_EFAULT;
                if (vm_write(k, buf, v, 128)) return -UK_EFAULT;
                return 128;
            } }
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
            if (pos + reclen > n) {
                /* phase91: 首记录装不下 EINVAL 不消费
                 * (宿主实测), 已有 pos 短计数回 */
                if (!pos) return -UK_EINVAL;
                break;
            }
            if (pos + reclen > good91) {
                /* phase91: 好前缀装不下整记录 EFAULT
                 * 且消费该记录 (宿主 straddle 实测);
                 * 已有 pos 回短计数不消费余记录 */
                if (pos) break;
                s->inotify[f->obj].qhead =
                    (h + 1) % UK_NINOTIFYQ;
                s->inotify[f->obj].qlen--;
                return -UK_EFAULT;
            }
            memset(hdr, 0, sizeof(hdr));
            uk_put32(hdr, 0, (uint32_t)s->inotify[f->obj].q[h].wd);
            uk_put32(hdr, 4, s->inotify[f->obj].q[h].mask);
            uk_put32(hdr, 8, s->inotify[f->obj].q[h].cookie);
            uk_put32(hdr, 12, reclen - 16);
            uk_mem_direct_write70(k, buf + pos, hdr, 16); /* phase74 */
            if (reclen > 16) {
                memset(k->mem + buf + pos + 16, 0, reclen - 16);
                uk_pg_touch_direct70(k->pg_state, k->maps,
                                     buf + pos + 16, reclen - 16);
                uk_mem_direct_write70(k, buf + pos + 16,
                       s->inotify[f->obj].q[h].name, nl + 1); /* phase74 */
            }
            pos += reclen;
            s->inotify[f->obj].qhead = (h + 1) % UK_NINOTIFYQ;
            s->inotify[f->obj].qlen--;
        }
        if (!pos) return -UK_EAGAIN;
        return (int32_t)pos; }
    case UK_FD_MQ: { /* distro phase143: mq 文件读面 QSIZE 行
        * (宿主实测 size=80, 行形 QSIZE/NOTIFY/SIGNO/
        * NOTIFY_PID; QSIZE 为在队消息字节和, send/recv
        * 同源更新)。offset 续读, EOF 回 0。 */
        char line[96]; int len; uint32_t qbytes = 0, i, got;
        if ((f->flags & 3u) == 1 || (f->flags & UK_O_PATH))
            return -UK_EBADF;
        if (f->obj < 0 || f->obj >= UK_NMQ ||
            !s->mq[f->obj].used)
            return -UK_EBADF;
        for (i = 0; i < s->mq[f->obj].nmsg; i++)
            qbytes += s->mq[f->obj].msg[i].len;
        len = snprintf(line, sizeof(line),
            "QSIZE:%-10u NOTIFY:%-10d SIGNO:%-10d "
            "NOTIFY_PID:%-10u\n", qbytes,
            s->mq[f->obj].notify_sig ? 1 : 0,
            s->mq[f->obj].notify_sig,
            s->mq[f->obj].notify_sig
                ? s->mq[f->obj].notify_pid : 0);
        if (len < 0) return -UK_EIO;
        if (f->off >= (uint32_t)len) return 0;
        got = (uint32_t)len - f->off;
        if (got > n) got = n;
        /* phase91: 文件面好前缀短计数, 首坏 EFAULT
         * 不推进 offset (EOF 首坏回 0 在上) */
        if (got > good91) {
            if (!good91) return -UK_EFAULT;
            got = good91;
        }
        uk_mem_direct_write70(k, buf, line + f->off, got); /* phase74 */
        f->off += got;
        uk_fd_off_sync(k, fd);
        return (int32_t)got; }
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
/* SELinux phase92: readv 逐段 extra 记录面 (宿主实测
 * timer/signal 记录跨 iovec 段拆分 4+4/64+64, 逐段
 * 委托 read63 首段过小误 EINVAL; 总长过小 EINVAL
 * 不消费, 空面首坏 EAGAIN, timer 部分拷贝回好字节
 * 且消费/零拷贝 EFAULT 消费, signal 不足 128 整面
 * EFAULT 且消费)。只放行, 写/读/删保留。 */
static int32_t uk_extra_readv92(uk_kernel *k, uint32_t fd,
                                uint64_t (*snap)[2], uint32_t cnt) {
    uk_extra_state *s = uk_extra(k); uk_fd *f = &k->fds[fd];
    uint8_t v[128]; uint32_t rec, total = 0, copied = 0, i;
    if (f->kind == UK_FD_TIMERFD) rec = 8;
    else if (f->kind == UK_FD_SIGNALFD) rec = 128;
    else return -UK_EINVAL;
    for (i = 0; i < cnt; i++) {
        total += snap[i][1] > rec ? rec : (uint32_t)snap[i][1];
        if (total >= rec) break;
    }
    if (total < rec) return -UK_EINVAL;
    if (f->kind == UK_FD_TIMERFD) {
        uint64_t c = ukx_timerfd_count(s, f->obj);
        if (!c) return -UK_EAGAIN;
        s->timerfds[f->obj].expirations = 0; /* 消费 */
        ukx_put64(v, 0, c);
    } else {
        uk_proc *p = uk_cur_proc(k); int sig, found = 0;
        if (f->obj < 0 || f->obj >= UK_NSIGNALFD ||
            !s->signalfds[f->obj].used)
            return -UK_EBADF;
        for (sig = 1; sig <= 64 && !found; sig++) {
            uint64_t bit = 1ull << (sig - 1);
            uint64_t *own = uk_own_pending(k, p);
            int in_own = own && (*own & bit);
            int in_proc = (p->pending & bit) &&
                (!p->pending_target[sig] ||
                 p->pending_target[sig] == uk_tls_tid);
            if ((in_proc || in_own) &&
                (s->signalfds[f->obj].mask & bit)) {
                if (in_own) *own &= ~bit;
                else { p->pending &= ~bit;
                       p->pending_target[sig] = 0; }
                memset(v, 0, sizeof(v));
                uk_put32(v, 0, (uint32_t)sig);
                uk_put32(v, 8, (uint32_t)p->sig_sender_pid[sig]);
                uk_put32(v, 12, (uint32_t)p->sig_sender_uid[sig]);
                found = 1;
            }
        }
        if (!found) return -UK_EAGAIN;
    }
    for (i = 0; i < cnt && copied < rec; i++) {
        uint64_t base = snap[i][0], len = snap[i][1];
        uint32_t want, good;
        if (!len) continue;
        want = len > rec - copied ? rec - copied : (uint32_t)len;
        if (base > UK_MEM || len > UK_MEM || base + len > UK_MEM)
            break; /* 越界段同首坏面 */
        good = uk_good_prefix88(k, (uint32_t)base, want, 2);
        if (good) {
            if (vm_write(k, (uint32_t)base, v + copied, good))
                break;
            copied += good;
        }
        if (good < want) break;
    }
    if (f->kind == UK_FD_SIGNALFD)
        return copied == rec ? (int32_t)rec : -UK_EFAULT;
    return copied ? (int32_t)copied : -UK_EFAULT;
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
        if (f->obj >= 0 && f->obj < UK_NSIGNALFD && s->signalfds[f->obj].used) {
            uint64_t pend = p->pending & s->signalfds[f->obj].mask; int s2;
            /* lk53: 定向 pending 不使余线程 signalfd 可读 */
            for (s2 = 1; s2 <= 64; s2++)
                if (p->pending_target[s2] &&
                    p->pending_target[s2] != uk_tls_tid)
                    pend &= ~(1ull << (s2 - 1));
            { uint64_t *own = uk_own_pending(k, p); /* lk53 */
              if (own) pend |= *own & s->signalfds[f->obj].mask; }
            if (pend) rev = 1;
        }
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
            if (s->uring[f->obj].ref <= 0) {
                ukx_reg_clear_all99(k, f->obj); /* CVE99 */
                ukx_armed_clear_all100(k, f->obj);
                s->uring[f->obj].used = 0;
            }
        } break;
    case UK_FD_FANOTIFY:
        if (f->obj >= 0 && f->obj < UK_NFAN) {
            s->fan[f->obj].ref += delta;
            if (s->fan[f->obj].ref <= 0) {
                int m;
                /* intercept phase113: 组关闭 outstanding
                 * pending 全 ALLOW 放行 (真内核口径),
                 * opener 重放/waiter 服务消费。 */
                for (m = 0; m < 16; m++)
                    if (s->fan[f->obj].perm[m].used &&
                        !s->fan[f->obj].perm[m].verdict)
                        s->fan[f->obj].perm[m].verdict = 1;
                for (m = 0; m < UK_NMARK; m++) {
                    s->fan[f->obj].mark[m].used = 0;
                    s->fan[f->obj].mark[m].nchild = 0;
                    ukx_child_free(&s->fan[f->obj].mark[m].child, &s->fan[f->obj].mark[m].child_cap);
                    free(s->fan[f->obj].mark[m].all121); /* intercept phase121 */
                    s->fan[f->obj].mark[m].all121 = NULL;
                    s->fan[f->obj].mark[m].nall121 = 0;
                    s->fan[f->obj].mark[m].all_cap121 = 0;
                }
                s->fan[f->obj].used = 0;
                /* CVE phase101: perm 槽未消费前保留组槽
                 * (verdict 含 outstanding ALLOW), 防新组
                 * 复用 memset 抹掉已裁决 DENY。 */
                s->fan[f->obj].closed101 = 1;
                /* CVE phase106: 未投递队列事件随组关闭
                 * 丢弃, 逐条末持有回收 (perm 槽仍持有
                 * 的条目由 holder 扫描保留); 旧面队列
                 * 残留且 holder 跳过 closed 组, 隐藏
                 * 条目永久泄漏占槽。 */
                { int q106;
                  for (q106 = 0; q106 < s->fan[f->obj].qlen;
                       q106++) {
                      int h106 = (s->fan[f->obj].qhead +
                                  q106) % UK_NFANQ;
                      uk_watch_discard106(k,
                          s->fan[f->obj].q[h106].file);
                  }
                  s->fan[f->obj].qlen = 0;
                  s->fan[f->obj].qhead = 0; }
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
    /* CVE phase87: extra fd 创建盖唯一 gen (旧面 memset
     * 后 gen=0, 持 gen 引用面与复用号 gen=0 条目同值
     * 误认同一 fd; 同 pipe/file 创建面口径)。 */
    k->fds[fd].gen = ++k->fd_gen_ctr;
    if (!k->fds[fd].gen) k->fds[fd].gen = ++k->fd_gen_ctr;
    return fd;
}

/* distro phase143: /dev/mqueue creat mq 对象面单源桥。
 * mq 状态在本文件, openat/stat/unlink/枚举在 uk_f_slice.inc
 * 与 ukernel.c (先于本文件包含), 故前置声明 + 本处定义。
 * 宿主 Linux 实测钉版 (上轮探针): creat /dev/mqueue/<name>
 * 建 mq 对象 (mode 按 creat 参数 & ~umask, size=80), 读回
 * QSIZE 行, write EINVAL, mq_open("/<name>") 同一对象,
 * send 后 QSIZE 随消息字节更新, unlink 后消失。旧面落
 * memfs 普通文件影子, 与 mq_open 对象双源分叉。只放行,
 * 写/读/删保留 (删走 mq_unlink 语义, ref 在场 pending)。 */
static int uk_mq_file_name143(const char *guest, char *name,
                              size_t cap) {
    const char *base;
    if (!guest || strncmp(guest, "/dev/mqueue/", 12)) return 0;
    base = guest + 12;
    if (!*base || strchr(base, '/') || strlen(base) + 2 > cap ||
        strlen(base) >= 63)
        return -1; /* 面内坏形 */
    snprintf(name, cap, "/%s", base);
    return 1;
}
static int uk_mq_file_idx143(uk_kernel *k, const char *guest) {
    char name[64]; int i, r;
    uk_extra_state *s = (uk_extra_state *)k->sys_extra;
    r = uk_mq_file_name143(guest, name, sizeof(name));
    if (r <= 0 || !s) return -1;
    for (i = 0; i < UK_NMQ; i++)
        if (s->mq[i].used && !s->mq[i].unlink_pending &&
            (!strcmp(s->mq[i].name, name) ||
             !strcmp(s->mq[i].name, name + 1)))
            return i;
    return -1;
}
static int uk_mq_file_stat143(uk_kernel *k, const char *guest,
                              uint32_t *mode, uint32_t *uid,
                              uint32_t *gid, uint64_t *ino) {
    int i = uk_mq_file_idx143(k, guest);
    uk_extra_state *s;
    if (i < 0) return 0;
    s = (uk_extra_state *)k->sys_extra;
    if (mode) *mode = 0100000u | (s->mq[i].mode & 07777u);
    if (uid) *uid = s->mq[i].uid;
    if (gid) *gid = s->mq[i].gid;
    if (ino) *ino = 0x6d710000u + (uint32_t)i;
    return 1;
}
static int uk_mq_fd_face143(uk_kernel *k, uk_fd *f,
                            uint32_t *mode, uint32_t *uid,
                            uint32_t *gid) {
    uk_extra_state *s = (uk_extra_state *)k->sys_extra;
    if (!s || f->kind != UK_FD_MQ || f->obj < 0 ||
        f->obj >= UK_NMQ || !s->mq[f->obj].used)
        return 0;
    *mode = 0100000u | (s->mq[f->obj].mode & 07777u);
    *uid = s->mq[f->obj].uid;
    *gid = s->mq[f->obj].gid;
    return 1;
}
static int32_t uk_mq_file_open143(uk_kernel *k,
                                  const char *guest,
                                  uint32_t flags, uint32_t mode) {
    char name[64]; int i, r, fd;
    uk_extra_state *s;
    uk_proc *p;
    r = uk_mq_file_name143(guest, name, sizeof(name));
    if (!r) return -100; /* 非 mq 面续原路 */
    if (r < 0) return -UK_ENOENT;
    if (flags & UK_O_DIRECTORY) return -UK_ENOTDIR;
    s = uk_extra(k); p = uk_cur_proc(k);
    i = uk_mq_file_idx143(k, guest);
    if (i >= 0) {
        if ((flags & 0xc0u) == 0xc0u && !(flags & UK_O_PATH))
            return -UK_EEXIST;
    } else {
        if (!(flags & 0x40u) || (flags & UK_O_PATH))
            return -UK_ENOENT;
        for (i = 0; i < UK_NMQ; i++) if (!s->mq[i].used) break;
        if (i == UK_NMQ) return -UK_ENOSPC;
        ukx_mq_clear_msgs(s, i);
        memset(&s->mq[i], 0, sizeof(s->mq[i]));
        s->mq[i].used = 1;
        snprintf(s->mq[i].name, sizeof(s->mq[i].name),
                 "%s", name);
        s->mq[i].maxmsg = 10;
        s->mq[i].msgsize = UK_MQ_MSGSIZE_MAX;
        s->mq[i].mode = (mode & 07777u) & ~k->umask_val;
        s->mq[i].uid = p ? p->euid : k->uid;
        s->mq[i].gid = p ? p->egid : k->gid;
    }
    fd = ukx_alloc_fd_kind(k, UK_FD_MQ, i, flags);
    if (fd < 0) return fd;
    s->mq[i].ref++;
    k->fds[fd].ctx = uk_label_for_path(k->pol, guest);
    k->fds[fd].gen = ++k->fd_gen_ctr;
    return fd;
}
static int uk_mq_file_unlink143(uk_kernel *k, const char *guest,
                                int removedir) {
    int i = uk_mq_file_idx143(k, guest);
    uk_extra_state *s;
    if (i < 0) return -100; /* 非 mq 对象续原路 */
    if (removedir) return -UK_ENOTDIR;
    s = (uk_extra_state *)k->sys_extra;
    s->mq[i].unlink_pending = 1;
    if (s->mq[i].ref <= 0) {
        ukx_mq_clear_msgs(s, i);
        s->mq[i].used = 0;
    }
    return 0;
}
static void uk_mq_dir_snapshot143(uk_kernel *k, uk_hostfile *h) {
    uk_extra_state *s = (uk_extra_state *)k->sys_extra;
    int i;
    if (!s) return;
    for (i = 0; i < UK_NMQ; i++) {
        const char *nm;
        if (!s->mq[i].used || s->mq[i].unlink_pending) continue;
        nm = s->mq[i].name[0] == '/' ? s->mq[i].name + 1
                                     : s->mq[i].name;
        if (*nm && !strchr(nm, '/'))
            uk_dir_add(h, nm, 8, 0x6d710000u + (uint32_t)i);
    }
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
/* intercept phase57: ukx_path 同解析但保留展开后 guest
 * 形, 供 inotify/fanotify 祖先并集补计 (暂存原路径
 * 由 uk_ancestor_search_hook_link 四槽匹配)。 */
static int ukx_path_guest(uk_kernel *k, uint32_t dirfd,
                          uint32_t addr, char *mpath, size_t cap,
                          char *guest, size_t gcap) {
    char raw[UK_PATH_CAP]; int e;
    { int e_ = vm_str(k, addr, raw, sizeof(raw)); if (e_) return e_; }
    e = uk_resolve_path(k, dirfd, raw, guest, gcap);
    if (e) return e;
    uk_memfs_path(k, guest, mpath, cap);
    return 0;
}
/* intercept phase95: watch 目标存在性/ONLYDIR 单源
 * (inotify_add_watch/fanotify_mark)。宿主实测钉版:
 * 跟随形悬空链接 ENOENT (旧面链接条目在即假成功)、
 * ONLYDIR 认展开目标 (链接到目录照常、链接到文件/
 * 悬空 ENOTDIR/ENOENT), DONT_FOLLOW 认链接本体
 * (悬空照常、ONLYDIR 链接本体 ENOTDIR)。exp_out 回
 * 有效目标 guest 形 (跟随=展开、DONT=本体), watch/
 * mark 按此键存 (同 inode 同 wd/mark)。失败不决策,
 * 只放行, 写/读/删保留。 */
static int ukx_watch_target95(uk_kernel *k, const char *guest,
                              int dont_follow, int onlydir,
                              char *exp_out, size_t exp_cap) {
    char exp[UK_PATH_CAP], mp[UK_PATH_CAP];
    uint32_t mode95 = 0; uint8_t dv95; int32_t fi; int e, isdir;
    snprintf(exp, sizeof(exp), "%s", guest);
    if (!dont_follow) {
        e = uk_expand_links(k, exp, sizeof(exp), 1, 0, "/",
                            NULL);
        if (e) return e;
    }
    uk_memfs_path(k, exp, mp, sizeof(mp));
    fi = uk_file_find(k, mp);
    isdir = ukx_path_is_dir(k, mp) || uk_is_dir_guest(k, exp) ||
            (uk_synth_stat_exists84(k, exp, &mode95) &&
             (mode95 & 0170000u) == 0040000u);
    if (fi < 0 && !isdir && strcmp(exp, "/") &&
        !uk_synth_stat_exists84(k, exp, NULL) &&
        !uk_dev_classify(k, exp, &dv95) &&
        (uk_persist_whiteouted(k, mp) ||
         !uk_persist_lower_exists(k, mp)))
        return -UK_ENOENT;
    if (onlydir && !isdir) return -UK_ENOTDIR;
    if (exp_out && exp_cap)
        snprintf(exp_out, exp_cap, "%s", exp);
    return 0;
}
static int ukx_xattr_idx(uk_extra_state *s, const char *path,
                         const char *name, int create) {
    int i, free_i = -1;
    for (i = 0; i < s->xattr_cap; i++) {
        if (s->xattr[i].used && !strcmp(s->xattr[i].path, path) &&
            !strcmp(s->xattr[i].name, name)) return i;
        if (!s->xattr[i].used && free_i < 0) free_i = i;
    }
    if (!create) return -1;
    if (free_i < 0) { /* phase31: 倍增扩容, 上限响亮 -1/ENOSPC */
        int nc;
        if (s->xattr_cap >= UKX_XATTR_MAX) return -1;
        nc = s->xattr_cap ? s->xattr_cap * 2 : 128;
        if (nc > UKX_XATTR_MAX) nc = UKX_XATTR_MAX;
        s->xattr = (struct ukx_xattr_ent *)xrealloc(
            s->xattr, sizeof(*s->xattr) * (size_t)nc);
        memset(s->xattr + s->xattr_cap, 0,
               sizeof(*s->xattr) * (size_t)(nc - s->xattr_cap));
        free_i = s->xattr_cap;
        s->xattr_cap = nc;
    }
    memset(&s->xattr[free_i], 0, sizeof(s->xattr[free_i]));
    s->xattr[free_i].used = 1;
    snprintf(s->xattr[free_i].path, sizeof(s->xattr[free_i].path),
             "%s", path);
    snprintf(s->xattr[free_i].name, sizeof(s->xattr[free_i].name),
             "%s", name);
    return free_i;
}
/* rootfs-boot phase30: 通用 xattr 同 inode 面。表仍按路径
 * 键, 硬链接组内每名一份同步副本: set/remove 成功面
 * 同步其余成员 (含 security.capability), link 入组复制
 * 既有条目, rename 迁移键 (覆盖目标旧键先清), unlink
 * 清该名键防同名新文件继承陈旧值。phase31 表动态扩容后仅达
 * UKX_XATTR_MAX 才成员副本缺失, 本名不回滚。security.selinux
 * 走本体面 guest_label 已组内传播 (phase29), 不入此表。 */
/* guest phase61: 下层硬链接 xattr 同 inode 面。rootfs
 * 下层 f1/f2 同 inode 时 setxattr f1 只 copy-up f1,
 * 此前 getxattr f2 同会话即 ENODATA (组同步只认上层
 * link_grp)。现以 copy-up 盖章 lower (dev,ino) 身份
 * 对账: 未 copy-up 的另一名经下层 stat 身份锚到已
 * copy-up 组员, get/list/remove/CREATE/REPLACE/
 * capability 同面; set/remove 同步全部组员 (link_grp
 * 或 lower 身份) 并逐组员落 meta。重建新文件
 * lower_ino=0 不继承; whiteout 名不锚。 */
static const char *ukx_xattr_guest(uk_kernel *k,
                                   const char *mpath) {
    uk_proc *pr = uk_cur_proc(k); size_t rl;
    if (!pr) return mpath;
    rl = strlen(pr->root_prefix);
    if (rl > 1 && !strncmp(mpath, pr->root_prefix, rl) &&
        mpath[rl] == '/')
        return mpath + rl;
    return mpath;
}
static int ukx_xattr_same_inode(uk_kernel *k, int32_t a,
                                int32_t b) {
    if (a < 0 || b < 0 || !k->files[a].used ||
        !k->files[b].used) return 0;
    /* rootfs-boot phase61: unlink/rename 覆盖一名后余名
     * nlink=1, 隐藏 fd 条目仍同 inode; 旧面只认
     * nlink>=2 致余名 set 不同步隐藏键 (余名删尽后
     * 隐藏 fd xattr 丢失), 双删两隐藏条目 nlink 均 1
     * 双向全断。曾入组 link_peer (phase60) 同认。 */
    if ((k->files[a].nlink >= 2 || k->files[a].link_peer ||
         k->files[b].link_peer) && k->files[a].link_grp &&
        k->files[a].link_grp == k->files[b].link_grp)
        return 1;
    return k->files[a].lower_ino &&
           k->files[a].lower_ino == k->files[b].lower_ino &&
           k->files[a].lower_dev == k->files[b].lower_dev;
}
static int32_t ukx_xattr_anchor(uk_kernel *k,
                                const char *mpath) {
    int32_t fi = uk_file_find(k, mpath); uint32_t i;
    char host[1024]; struct stat st;
    const char *guest;
    if (fi >= 0) return fi;
    guest = ukx_xattr_guest(k, mpath);
    if (uk_persist_whiteouted(k, guest)) return -1;
    if (uk_host_resolve(k, guest, host, sizeof(host), 0) != 0 ||
        lstat(host, &st) != 0 ||
        (!S_ISREG(st.st_mode) && !S_ISLNK(st.st_mode)))
        return -1; /* rootfs-boot phase65: 链接余名同锚 */
    for (i = 0; i < UK_NFILE; i++)
        if (k->files[i].used && k->files[i].lower_ino &&
            k->files[i].lower_ino == (uint64_t)st.st_ino &&
            k->files[i].lower_dev == (uint64_t)st.st_dev)
            return (int32_t)i;
    return -1;
}
static int ukx_xattr_find(uk_kernel *k, const char *mpath,
                          const char *name) {
    uk_extra_state *s = uk_extra(k);
    int idx = ukx_xattr_idx(s, mpath, name, 0);
    int32_t anchor; uint32_t i;
    if (idx >= 0) return idx;
    anchor = ukx_xattr_anchor(k, mpath);
    if (anchor < 0) return -1;
    for (i = 0; i < UK_NFILE; i++) {
        if (!ukx_xattr_same_inode(k, anchor, (int32_t)i))
            continue;
        idx = ukx_xattr_idx(s, k->files[i].path, name, 0);
        if (idx >= 0) return idx;
    }
    return -1;
}
static int ukx_xattr_path_in_group(uk_kernel *k,
                                   const char *mpath,
                                   const char *path) {
    int32_t anchor; uint32_t i;
    if (!strcmp(path, mpath)) return 1;
    anchor = ukx_xattr_anchor(k, mpath);
    if (anchor < 0) return 0;
    for (i = 0; i < UK_NFILE; i++)
        if (k->files[i].used &&
            !strcmp(k->files[i].path, path) &&
            ukx_xattr_same_inode(k, anchor, (int32_t)i))
            return 1;
    return 0;
}
static void ukx_xattr_group_sync(uk_kernel *k, const char *mpath,
                                 const char *name,
                                 const uint8_t *val, uint32_t vlen,
                                 int remove_) {
    uk_extra_state *s = uk_extra(k);
    int32_t fi = uk_file_find(k, mpath); uint32_t i;
    int32_t anchor = ukx_xattr_anchor(k, mpath);
    uint8_t vbuf[256];
    if (anchor < 0) return; /* guest phase61 lower 身份组 */
    /* phase31: val 可指表内条目, 扩容 realloc 后悬空,
     * 先本地拷贝 (vlen<=256 由 set 面保证)。 */
    if (!remove_ && val && vlen <= sizeof(vbuf)) {
        memcpy(vbuf, val, vlen); val = vbuf;
    }
    for (i = 0; i < UK_NFILE; i++) {
        int idx;
        if (!k->files[i].used || (int32_t)i == fi ||
            !ukx_xattr_same_inode(k, anchor, (int32_t)i))
            continue;
        idx = ukx_xattr_idx(s, k->files[i].path, name, 0);
        if (remove_) {
            if (idx >= 0) s->xattr[idx].used = 0;
            continue;
        }
        if (idx < 0)
            idx = ukx_xattr_idx(s, k->files[i].path, name, 1);
        if (idx < 0) continue; /* 达扩容上限登记 */
        memcpy(s->xattr[idx].val, val, vlen);
        s->xattr[idx].vlen = vlen;
    }
}
static void ukx_xattr_link_sync(uk_kernel *k, const char *src,
                                const char *dst) {
    uk_extra_state *s = uk_extra(k); int i, n0 = s->xattr_cap;
    /* phase31: 只扫入组前条目 (新副本 path=dst 本不命中);
     * name/val 先本地拷贝防扩容 realloc 悬空指针。 */
    for (i = 0; i < n0; i++) {
        int idx; char nm[64]; uint8_t vb[256]; uint32_t vl;
        if (!s->xattr[i].used || strcmp(s->xattr[i].path, src))
            continue;
        snprintf(nm, sizeof(nm), "%s", s->xattr[i].name);
        vl = s->xattr[i].vlen;
        memcpy(vb, s->xattr[i].val, vl);
        idx = ukx_xattr_idx(s, dst, nm, 0);
        if (idx < 0)
            idx = ukx_xattr_idx(s, dst, nm, 1);
        if (idx < 0) continue; /* 达扩容上限登记 */
        memcpy(s->xattr[idx].val, vb, vl);
        s->xattr[idx].vlen = vl;
    }
}
static void ukx_xattr_rename(uk_kernel *k, const char *oldp,
                             const char *newp) {
    uk_extra_state *s = uk_extra(k); int i;
    size_t ol = strlen(oldp);
    if (!strcmp(oldp, newp)) return;
    for (i = 0; i < s->xattr_cap; i++)
        if (s->xattr[i].used && !strcmp(s->xattr[i].path, newp))
            s->xattr[i].used = 0; /* 覆盖目标旧键 */
    for (i = 0; i < s->xattr_cap; i++) {
        char np[UK_PATH_CAP];
        if (!s->xattr[i].used) continue;
        if (strcmp(s->xattr[i].path, oldp) &&
            !(strncmp(s->xattr[i].path, oldp, ol) == 0 &&
              s->xattr[i].path[ol] == '/')) continue;
        if (snprintf(np, sizeof(np), "%s%s", newp,
                     s->xattr[i].path + ol) >= (int)sizeof(np)) {
            s->xattr[i].used = 0; /* 超长登记不截断碰撞 */
            continue;
        }
        snprintf(s->xattr[i].path, sizeof(s->xattr[i].path),
                 "%s", np);
    }
}
static void ukx_xattr_unlink(uk_kernel *k, const char *mpath) {
    uk_extra_state *s = uk_extra(k); int i;
    for (i = 0; i < s->xattr_cap; i++)
        if (s->xattr[i].used && !strcmp(s->xattr[i].path, mpath))
            s->xattr[i].used = 0;
}
/* rootfs-boot phase62: 下层 hostfile fd xattr 身份面。
 * fd 按打开名键时, unlink 清 copy-up 条目与键 (hostfile
 * fd 不计 memfs 保活引用) 致删后 fget ENODATA, 未
 * copy-up 删后 fset 落原名键同名重建误继承。现删名/
 * 覆盖且无余上层组员承接时, 有 hostfile fd 引用同
 * 下层身份则键迁身份合成键 (不落 persist/不入目录面);
 * fd 面解析先认同身份上层条目 (隐藏/余名), 无条目认
 * 合成键。末关回收合成键防孤儿占表。只放行不变。 */
static int ukx_hostfile_xattr_key(uk_kernel *k, uk_hostfile *h,
                                  char *out, size_t cap) {
    struct stat st;
    (void)k;
    /* rootfs-boot phase65: 链接本体 fd 身份取 lstat,
     * 跟随打开的普通文件 fd 仍取 stat 目标身份。 */
    if (!h->host[0] ||
        ((h->snap_mode & 0170000u) == 0120000u
             ? lstat(h->host, &st) : stat(h->host, &st)) != 0 ||
        (!S_ISREG(st.st_mode) && !S_ISLNK(st.st_mode)))
        return -1;
    snprintf(out, cap, "\001ukhostxattr%llu-%llu",
             (unsigned long long)st.st_dev,
             (unsigned long long)st.st_ino);
    return 0;
}
/* rootfs-boot phase63: 合成键面 security.selinux 标签。
 * phase62 合成键只迁通用 xattr, 显式标随 copy-up 条目
 * 清除丢失, 未 copy-up 删后 fd set 落合成名 copy-up
 * 失败, get 回合成名推导标。现迁移时同暂存显式标
 * (表内 security.selinux) 与原路径推导基线 (内部名
 * \001ukderived, guest 命名空间校验不可达/list 不
 * 泄漏), 合成键 selinux 面 ukx_secore_synthetic 同
 * 本体面口径 get/set/remove/CREATE/REPLACE 只放行。
 * 无上层条目删名/覆盖 (fi<0) 同迁移: 身份取下层
 * stat, 只暂存推导基线 (显式标必已 copy-up)。 */
static void ukx_synth_store(uk_kernel *k, const char *key,
                            const char *name, const char *val) {
    uk_extra_state *s = uk_extra(k);
    int idx = ukx_xattr_idx(s, key, name, 0);
    size_t vl = strlen(val);
    if (idx < 0) idx = ukx_xattr_idx(s, key, name, 1);
    if (idx < 0 || vl > sizeof(s->xattr[idx].val)) return;
    memcpy(s->xattr[idx].val, val, vl);
    s->xattr[idx].vlen = (uint32_t)vl;
}
static int ukx_xattr_hostfile_migrate(uk_kernel *k,
                                      const char *mpath,
                                      int32_t fi) {
    uint32_t i; char key[UK_PATH_CAP];
    uint64_t ldev, lino;
    if (fi >= 0) {
        if (fi >= UK_NFILE || !k->files[fi].used ||
            !k->files[fi].lower_ino ||
            ((k->files[fi].mode & 0170000u) != 0100000u &&
             (k->files[fi].mode & 0170000u) != 0120000u))
            return 0; /* rootfs-boot phase65: 链接条目同迁 */
        ldev = k->files[fi].lower_dev;
        lino = k->files[fi].lower_ino;
    } else { /* phase63: 无条目面身份取下层 stat */
        char host[1024]; struct stat st;
        const char *guest = ukx_xattr_guest(k, mpath);
        if (uk_persist_whiteouted(k, guest) ||
            uk_host_resolve(k, guest, host, sizeof(host), 0) != 0 ||
            lstat(host, &st) != 0 ||
            (!S_ISREG(st.st_mode) && !S_ISLNK(st.st_mode)))
            return 0; /* rootfs-boot phase65 */
        ldev = (uint64_t)st.st_dev;
        lino = (uint64_t)st.st_ino;
    }
    for (i = 0; i < UK_NFILE; i++)
        if ((int32_t)i != fi && k->files[i].used &&
            k->files[i].lower_ino == lino &&
            k->files[i].lower_dev == ldev)
            return 0; /* 余上层组员承接, fd 面解析认其名 */
    for (i = 0; i < UK_NHOSTF; i++) {
        uk_hostfile *h = &k->hostfiles[i];
        struct stat st;
        if (!h->used || h->is_dir || h->gen || !h->host[0] ||
            ((h->snap_mode & 0170000u) == 0120000u
                 ? lstat(h->host, &st) : stat(h->host, &st)) != 0 ||
            (!S_ISREG(st.st_mode) && !S_ISLNK(st.st_mode)) ||
            (uint64_t)st.st_dev != ldev ||
            (uint64_t)st.st_ino != lino)
            continue; /* rootfs-boot phase65 */
        snprintf(key, sizeof(key), "\001ukhostxattr%llu-%llu",
                 (unsigned long long)ldev,
                 (unsigned long long)lino);
        ukx_xattr_rename(k, mpath, key);
        /* phase63: 推导基线 (显式标暂清后按原路径推导)
         * + 显式标暂存, 条目清除后 fd 面同源。 */
        { char derived[128], explicit_[96];
          explicit_[0] = 0;
          if (fi >= 0 && k->files[fi].guest_label[0]) {
              snprintf(explicit_, sizeof(explicit_), "%s",
                       k->files[fi].guest_label);
              k->files[fi].guest_label[0] = 0;
              uk_secore_label_for_mpath(k, mpath, derived,
                                        sizeof(derived));
              snprintf(k->files[fi].guest_label,
                       sizeof(k->files[fi].guest_label), "%s",
                       explicit_);
          } else
              uk_secore_label_for_mpath(k, mpath, derived,
                                        sizeof(derived));
          ukx_synth_store(k, key, "\001ukderived", derived);
          if (explicit_[0])
              ukx_synth_store(k, key, "security.selinux",
                              explicit_); }
        return 1;
    }
    return 0;
}
/* rootfs-boot phase63: 合成键 security.selinux 面, 口径
 * 同 uk_secore_xattr 本体面 (只放行, relabel 决策记录,
 * 失败不决策), 存储走合成键表项, 不落 persist。 */
static int32_t ukx_secore_synthetic(uk_kernel *k, int mode,
                                    const char *mpath,
                                    uint32_t val_addr,
                                    uint32_t size, uint32_t flags) {
    uk_extra_state *s = uk_extra(k);
    int eidx = ukx_xattr_idx(s, mpath, "security.selinux", 0);
    int bidx = ukx_xattr_idx(s, mpath, "\001ukderived", 0);
    char eff[128], base[128];
    if (bidx >= 0 && s->xattr[bidx].vlen < sizeof(base)) {
        memcpy(base, s->xattr[bidx].val, s->xattr[bidx].vlen);
        base[s->xattr[bidx].vlen] = 0;
    } else
        uk_secore_label_for_mpath(k, mpath, base, sizeof(base));
    if (eidx >= 0 && s->xattr[eidx].vlen < sizeof(eff)) {
        memcpy(eff, s->xattr[eidx].val, s->xattr[eidx].vlen);
        eff[s->xattr[eidx].vlen] = 0;
    } else
        snprintf(eff, sizeof(eff), "%s", base);
    if (mode == 1) {
        uint32_t ll = (uint32_t)strlen(eff);
        if (!size) return (int32_t)ll;
        if (size < ll) return -UK_ERANGE;
        if (vm_write(k, val_addr, (const uint8_t *)eff, ll))
            return -UK_EFAULT;
        return (int32_t)ll;
    }
    if (mode == 0) {
        char val[128]; uint32_t len = size;
        static const char *rf[] = { "relabelfrom" };
        static const char *rt[] = { "relabelto" };
        if (flags & ~3u) return -UK_EINVAL;
        if (len >= sizeof(val)) return -UK_EINVAL;
        if (uk_mem_check(k, val_addr, len, 1)) return -UK_EFAULT;
        memcpy(val, k->mem + val_addr, len); val[len] = 0;
        while (len && val[len - 1] == 0) val[--len] = 0;
        if (!uk_secore_ctx_valid(k, val)) return -UK_EINVAL;
        if ((flags & 1) && eidx >= 0) return -UK_EEXIST;
        if ((flags & 2) && eidx < 0) return -61;
        uk_secore_obj_hook(k, eff, "file", rf, 1, "setxattr");
        uk_secore_obj_hook(k, val, "file", rt, 1, "setxattr");
        ukx_synth_store(k, mpath, "security.selinux", val);
        return 0;
    }
    if (eidx < 0) return -61; /* remove 无显式标 ENODATA */
    { static const char *rf[] = { "relabelfrom" };
      static const char *rt[] = { "relabelto" };
      uk_secore_obj_hook(k, eff, "file", rf, 1, "removexattr");
      uk_secore_obj_hook(k, base, "file", rt, 1, "removexattr"); }
    s->xattr[eidx].used = 0;
    return 0;
}
static void ukx_xattr_hostfile_close(uk_kernel *k, int32_t obj) {
    char key[UK_PATH_CAP]; uint32_t i;
    uk_hostfile *h;
    if (obj < 0 || obj >= UK_NHOSTF) return;
    h = &k->hostfiles[obj];
    if (!h->used || h->is_dir ||
        ukx_hostfile_xattr_key(k, h, key, sizeof(key)))
        return;
    for (i = 0; i < UK_NHOSTF; i++) {
        char k2[UK_PATH_CAP];
        if ((int32_t)i == obj || !k->hostfiles[i].used ||
            k->hostfiles[i].is_dir)
            continue;
        if (!ukx_hostfile_xattr_key(k, &k->hostfiles[i], k2,
                                    sizeof(k2)) &&
            !strcmp(k2, key))
            return; /* 另一 hostfile 同身份仍引用 */
    }
    ukx_xattr_unlink(k, key);
}
/* rootfs-boot phase32: 通用 xattr persist 面 (声明见
 * uk_persist.inc)。dump 该路径全部条目为 hex 行集随
 * .ukmeta 落盘 (名/值任意字节安全, security.selinux
 * 本体面不入表不在此列, guest_label 已随 meta 首行);
 * load 校验 hex/长度/命名空间后入表, 畸形丢弃不伪造;
 * fp 复用 phase25 指纹 (fi=-1 不含 label, label 另有
 * 跟踪比较)。硬链接组每名各存一份副本, 重启后各名
 * 值正确; phase33 起 linkgrp 随 meta 落盘, 组同步
 * 跨重启恢复 (uk_persist.inc)。 */
static uint64_t ukx_xattr_persist_fp(uk_kernel *k, const char *mpath) {
    return ukx_xattr_fp(k, mpath, -1);
}
static char *ukx_xattr_persist_dump(uk_kernel *k, const char *mpath,
                                    size_t *outlen) {
    static const char hx[] = "0123456789abcdef";
    uk_extra_state *s = uk_extra(k);
    char *buf = NULL; size_t len = 0, cap = 0; int i;
    *outlen = 0;
    for (i = 0; i < s->xattr_cap; i++) {
        size_t nl, need, pos; uint32_t j;
        if (!s->xattr[i].used || s->xattr[i].name[0] == '\001' ||
            strcmp(s->xattr[i].path, mpath))
            continue; /* phase63 内部基线名不落盘/不入指纹 */
        nl = strlen(s->xattr[i].name);
        need = 6 + nl * 2 + 1 + (size_t)s->xattr[i].vlen * 2 + 1;
        if (len + need > cap) {
            cap = (len + need) * 2 + 256;
            buf = (char *)xrealloc(buf, cap);
        }
        pos = len;
        memcpy(buf + pos, "xattr ", 6); pos += 6;
        for (j = 0; j < nl; j++) {
            uint8_t c = (uint8_t)s->xattr[i].name[j];
            buf[pos++] = hx[c >> 4]; buf[pos++] = hx[c & 15];
        }
        buf[pos++] = ' ';
        for (j = 0; j < s->xattr[i].vlen; j++) {
            uint8_t c = s->xattr[i].val[j];
            buf[pos++] = hx[c >> 4]; buf[pos++] = hx[c & 15];
        }
        buf[pos++] = '\n';
        len = pos;
    }
    *outlen = len;
    return buf;
}
static int ukx_hexval(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}
static void ukx_xattr_persist_load(uk_kernel *k, const char *mpath,
                                   const char *hexname,
                                   const char *hexval) {
    uk_extra_state *s = uk_extra(k);
    char name[64]; uint8_t val[256];
    size_t hn = strlen(hexname), hv = strlen(hexval), i;
    int idx;
    if (!hn || (hn & 1) || hn / 2 >= sizeof(name)) return;
    if ((hv & 1) || hv / 2 > sizeof(val)) return;
    for (i = 0; i < hn / 2; i++) {
        int a = ukx_hexval(hexname[2 * i]),
            b = ukx_hexval(hexname[2 * i + 1]);
        if (a < 0 || b < 0) return;
        name[i] = (char)((a << 4) | b);
        if (!name[i]) return; /* 内嵌 NUL 畸形丢弃 */
    }
    name[hn / 2] = 0;
    for (i = 0; i < hv / 2; i++) {
        int a = ukx_hexval(hexval[2 * i]),
            b = ukx_hexval(hexval[2 * i + 1]);
        if (a < 0 || b < 0) return;
        val[i] = (uint8_t)((a << 4) | b);
    }
    /* 同 set 面命名空间口径: 未知前缀/security.selinux
     * 本体面不入通用表, 畸形 meta 不伪造条目。 */
    { const char *dot = strchr(name, '.');
      if (!dot || !dot[1]) return;
      if (strncmp(name, "user.", 5) &&
          strncmp(name, "security.", 9) &&
          strncmp(name, "trusted.", 8)) return;
      if (!strcmp(name, "security.selinux")) return; }
    idx = ukx_xattr_idx(s, mpath, name, 1);
    if (idx < 0) return; /* 达扩容上限登记 */
    memcpy(s->xattr[idx].val, val, hv / 2);
    s->xattr[idx].vlen = (uint32_t)(hv / 2);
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
    int idx = ukx_xattr_find(k, mpath, "security.capability");
    if (idx < 0) return 0;
    return uk_fcaps_parse(s->xattr[idx].val, s->xattr[idx].vlen,
                          perm, inh, eff) == 0;
}
/* killpriv 面清文件能力 (mpath 同 xattr 键; phase30 组内
 * 副本同清, 防经另一硬链接名 exec 保留能力)。 */
static void uk_file_caps_clear(uk_kernel *k, const char *mpath) {
    uk_extra_state *s = uk_extra(k);
    int idx = ukx_xattr_idx(s, mpath, "security.capability", 0);
    if (idx >= 0) s->xattr[idx].used = 0;
    ukx_xattr_group_sync(k, mpath, "security.capability",
                         NULL, 0, 1);
}
/* guest phase60: 通用 xattr set/remove 下层 copy-up +
 * persist meta 即时落盘 (同 security.selinux 本体面
 * uk_secore_xattr 模板)。此前 setxattr 下层文件只入
 * 内存表, 无 copy-up/meta, 跨重启 xattr (含
 * security.capability 文件能力) 全丢。copy-up 失败
 * (特殊文件等) 维持内存面成功不改旧口径, 登记边界。 */
static int32_t ukx_xattr_copyup(uk_kernel *k, const char *mpath) {
    int32_t fi = uk_file_find(k, mpath);
    uk_proc *p; const char *guest = mpath; size_t rl;
    if (fi >= 0) return fi;
    p = uk_cur_proc(k);
    rl = strlen(p->root_prefix);
    if (rl > 1 && !strncmp(mpath, p->root_prefix, rl) &&
        mpath[rl] == '/')
        guest = mpath + rl;
    return uk_overlay_copyup(k, guest, mpath);
}
static void ukx_xattr_meta(uk_kernel *k, int32_t fi,
                           const char *mpath) {
    uint32_t i;
    if (fi < 0 || !uk_persist_active() ||
        uk_persist_excluded(mpath)) return;
    (void)uk_persist_write_meta(k, &k->files[fi]);
    /* guest phase61: 组员 meta 同落, 任一名重启可见 */
    for (i = 0; i < UK_NFILE; i++)
        if ((int32_t)i != fi &&
            ukx_xattr_same_inode(k, fi, (int32_t)i) &&
            !uk_persist_excluded(k->files[i].path))
            (void)uk_persist_write_meta(k, &k->files[i]);
}
/* rootfs-boot phase64: 合成键标签与硬链余名对账。一名删
 * 后 fd 显式标暂存合成键 (phase63), 未 copy-up 余名
 * get 此前回推导标、remove ENODATA、CREATE 假成功。
 * 现余名无上层条目/锚组员时按 lower 身份认合成键显式
 * 标: get/remove 走合成面, set CREATE EEXIST, set 成功
 * 后清合成显式标 (上层条目承接, fd 解析认余名)。 */
static int ukx_secore_synth_key(uk_kernel *k, const char *mpath,
                                char *key, size_t cap) {
    uk_extra_state *s = uk_extra(k);
    const char *guest; char host[1024]; struct stat st;
    if (uk_file_find(k, mpath) >= 0) return 0;
    if (ukx_xattr_anchor(k, mpath) >= 0) return 0;
    guest = ukx_xattr_guest(k, mpath);
    if (uk_persist_whiteouted(k, guest)) return 0;
    if (uk_host_resolve(k, guest, host, sizeof(host), 0) != 0 ||
        lstat(host, &st) != 0 ||
        (!S_ISREG(st.st_mode) && !S_ISLNK(st.st_mode)))
        return 0; /* rootfs-boot phase65: 链接余名认合成键 */
    snprintf(key, cap, "\001ukhostxattr%llu-%llu",
             (unsigned long long)st.st_dev,
             (unsigned long long)st.st_ino);
    return ukx_xattr_idx(s, key, "security.selinux", 0) >= 0;
}
/* xattr 通用: mode 0=set 1=get 2=list 3=remove; path 已是 memfs 路径,
 * fd 形态由调用方先转路径。security.selinux 由 SELinux 本体面
 * (uk_selinux_core.inc) 与文件标签存储同源承接: get 回显式标/
 * filecon 推导标, set 落 guest_label (+persist meta), list 恒
 * 含该名, remove 清显式标回推导标。只放行不拒绝。 */

/* ark122: incfs xattr 面 (公开形状 clean-room 笔记
 * research/android-real-kernel/incfs-xattr-phase122.md)。
 * user.incfs.id=32 hex 串, size=int64 全长, metadata=
 * blob。live incremental-fs 挂载视图与 backing 别名
 * 同内容身份 (同 ark121): 登记 id/metadata 双向可见,
 * size 未登记以 backing 实际长度合成 int64 LE 只读面,
 * id/metadata 无登记 ENODATA 不虚构。非 incfs/umount
 * 后合成面消失, backing 登记保留。目标不存在不命中
 * (ENOENT 旧面不变)。 */
static int uk_incfs_xattr122(uk_kernel *k, const char *mpath,
                             char *alias, size_t acap,
                             uint64_t *size_out, int *is_reg) {
    const char *g = ukx_xattr_guest(k, mpath);
    uk_proc *pr = uk_cur_proc(k);
    int i;
    if (alias && acap) alias[0] = 0;
    if (size_out) *size_out = 0;
    if (is_reg) *is_reg = 0;
    for (i = 0; i < UK_NMOUNT; i++) {
        const uk_mount *m = &k->mounts[i];
        const char *roots[3];
        int r;
        if (!uk_mount_live(k, m) ||
            strcmp(m->fstype, "incremental-fs"))
            continue;
        roots[0] = m->guest; roots[1] = m->guest_abs;
        roots[2] = m->guest_base;
        for (r = 0; r < 3; r++) {
            size_t l;
            char ag[UK_PATH_CAP];
            const char *other;
            int32_t fi;
            struct stat st;
            char host[1024];
            int exists = 0, reg = 0;
            uint64_t fsz = 0;
            if (!roots[r][0]) continue;
            l = strlen(roots[r]);
            if (strcmp(g, roots[r]) &&
                (strncmp(g, roots[r], l) ||
                 (l > 1 && g[l] != '/')))
                continue;
            other = (r == 2) ? m->guest : m->guest_base;
            if (!other[0]) continue;
            if (snprintf(ag, sizeof(ag), "%s%s", other,
                         g + l) >= (int)sizeof(ag))
                continue;
            if (alias && acap) {
                if (g != mpath)
                    snprintf(alias, acap, "%s%s",
                             pr->root_prefix, ag);
                else
                    snprintf(alias, acap, "%s", ag);
            }
            fi = uk_file_find(k, mpath);
            if (fi < 0 && alias && alias[0])
                fi = uk_file_find(k, alias);
            if (fi >= 0) {
                uint32_t mt = k->files[fi].mode & 0170000u;
                exists = 1;
                reg = (!mt || mt == 0100000u);
                fsz = k->files[fi].len;
            } else if ((uk_host_resolve(k, g, host,
                                         sizeof(host), 0) == 0 &&
                        stat(host, &st) == 0) ||
                       (uk_host_resolve(k, ag, host,
                                         sizeof(host), 0) == 0 &&
                        stat(host, &st) == 0)) {
                exists = 1;
                reg = S_ISREG(st.st_mode);
                fsz = reg ? (uint64_t)st.st_size : 0;
            } else {
                const char *bn = strrchr(g, '/');
                bn = bn ? bn + 1 : g;
                if (r != 2 && (!strcmp(bn, ".pending_reads") ||
                               !strcmp(bn, ".log")))
                    exists = 1; /* 伪文件零面 */
            }
            if (!exists) return 0;
            if (size_out) *size_out = fsz;
            if (is_reg) *is_reg = reg;
            return 1;
        }
    }
    return 0;
}
static int uk_incfs_ctx122(uk_kernel *k, const char *mpath) {
    char alias[UK_PATH_CAP];
    return uk_incfs_xattr122(k, mpath, alias, sizeof(alias),
                              NULL, NULL);
}
/* ark123: incfs 伪文件 xattr 存在面 + follow 形链接展开。
 * 伪文件 .pending_reads/.log stat/read 存在 (ark120),
 * 旧 xattr 路径形恒 ENOENT (解析面不认伪文件/backing
 * 无此名), 与存在面矛盾。入口按原始路径 (绝对形或
 * AT_FDCWD 相对 cwd 形) 认挂载根伪文件, guest 形直达
 * ukx_xattr: get ENODATA、list 仅 security.selinux、
 * set/remove EROFS (只读生成面同 ark120 写面)。
 * backing 同名与 umount 后不命中, ENOENT 旧面不变;
 * dirfd 相对伪文件登记未建。follow 形 (5/8/11/14 与
 * xattrat 非 NOFOLLOW) 旧面不展开最终链接, get/set/
 * list 恒落链接本体 (目标 user 星/incfs id/size 全
 * ENODATA), l 形与 follow 无区别; 现 follow 展开最终
 * 链接到目标身份, l 形/NOFOLLOW 不变, 悬空 follow
 * ENOENT。祖先 hook 仍记展开前原路径。只放行。 */
static int uk_incfs_pseudo_xattr123(uk_kernel *k,
                                    uint32_t dirfd,
                                    const char *raw,
                                    char *guest_out,
                                    size_t cap) {
    char cand[UK_PATH_CAP];
    if (!raw[0]) return 0;
    if (raw[0] == '/') {
        if (uk_path_normalize("/", raw, cand, sizeof(cand)))
            return 0;
    } else if ((int32_t)dirfd == -100) {
        char cwd123[UK_PATH_CAP];
        /* ark127: chroot 入挂载点 cwd 视图 "/" 为挂载
         * 视图身份, 非挂载前底层; 候选按根视图拼。 */
        if (uk_incfs_chroot_root_view127(k, k->cwd)) {
            if (uk_path_normalize("/", raw, cand,
                                  sizeof(cand)))
                return 0;
        } else {
            /* ark125: 挂载前 cwd 底层身份不认伪文件 */
            if (uk_incfs_cwd_covered125(k)) return 0;
            uk_cwd_view(k, cwd123, sizeof(cwd123));
            if (uk_path_normalize(cwd123, raw, cand,
                                  sizeof(cand)))
                return 0;
        }
    } else return 0;
    if (!uk_incfs_pseudo120(k, cand, NULL)) return 0;
    snprintf(guest_out, cap, "%s", cand);
    return 1;
}
/* ark123: mpath 形伪文件判定。挂载视图伪文件经
 * uk_memfs_path 映射为 backing 形 (guest_base/.log),
 * uk_incfs_pseudo120 只认挂载根形; backing 形且无
 * 真文件条目时同认伪文件 (backing 真 .log 文件不
 * 误伤, 直达 backing 伪名入口预检仍 ENOENT)。 */
static int uk_incfs_pseudo_mpath123(uk_kernel *k,
                                    const char *mpath) {
    const char *g = ukx_xattr_guest(k, mpath);
    const char *bn = strrchr(g, '/');
    int i;
    if (uk_incfs_pseudo120(k, g, NULL)) return 1;
    if (!bn || (strcmp(bn + 1, ".pending_reads") &&
                strcmp(bn + 1, ".log")))
        return 0;
    if (uk_file_find(k, mpath) >= 0) return 0;
    for (i = 0; i < UK_NMOUNT; i++) {
        const uk_mount *m = &k->mounts[i];
        size_t bl;
        if (!uk_mount_live(k, m) ||
            strcmp(m->fstype, "incremental-fs") ||
            !m->guest_base[0])
            continue;
        bl = strlen(m->guest_base);
        if ((size_t)(bn - g) == bl &&
            !strncmp(g, m->guest_base, bl))
            return 1;
    }
    return 0;
}
static int uk_xattr_follow123(uk_kernel *k, char *guest,
                              size_t gcap, char *mpath,
                              size_t mcap) {
    char exp123[UK_PATH_CAP]; int e123;
    snprintf(exp123, sizeof(exp123), "%s", guest);
    e123 = uk_expand_links(k, exp123, sizeof(exp123), 1, 0,
                           "/", NULL);
    if (e123) return e123;
    snprintf(guest, gcap, "%s", exp123);
    uk_memfs_path(k, guest, mpath, mcap);
    return 0;
}
static int32_t ukx_xattr(uk_kernel *k, int mode, const char *mpath,
                         uint32_t name_addr, uint32_t val_addr,
                         uint32_t size, uint32_t flags) {
    uk_extra_state *s = uk_extra(k); char name[64]; int idx;
    if (mode == 2) { /* list: name_addr=buf, val_addr=size (listxattr 形态) */
        uint32_t need = 0, pos = 0; int i, has_trusted = 0;
        /* ark122: incfs 挂载视图 list 含合成 size 名,
         * backing 别名登记名同可见 */
        char alias122[UK_PATH_CAP]; int inc122, reg122 = 0;
        int synth122 = 0;
        size = val_addr; val_addr = name_addr;
        inc122 = uk_incfs_xattr122(k, mpath, alias122,
                                   sizeof(alias122), NULL,
                                   &reg122);
        if (inc122 && reg122) {
            synth122 = 1;
            for (i = 0; i < s->xattr_cap; i++)
                if (s->xattr[i].used &&
                    !strcmp(s->xattr[i].name,
                            "user.incfs.size") &&
                    (!strcmp(s->xattr[i].path, mpath) ||
                     (alias122[0] &&
                      !strcmp(s->xattr[i].path, alias122))))
                    synth122 = 0; /* 已登记走存储面 */
        }
        need = (uint32_t)sizeof("security.selinux"); /* 本体面恒在 */
        if (synth122)
            need += (uint32_t)sizeof("user.incfs.size");
        { char seen[256][64]; int nseen = 0;
          for (i = 0; i < s->xattr_cap; i++) {
            int j, dup = 0;
            if (!s->xattr[i].used ||
                s->xattr[i].name[0] == '\001' || /* phase63 内部基线名不泄漏 */
                !(ukx_xattr_path_in_group(k, mpath,
                                         s->xattr[i].path) ||
                  (alias122[0] &&
                   !strcmp(s->xattr[i].path, alias122))) ||
                !strcmp(s->xattr[i].name, "security.selinux"))
                continue;
            for (j = 0; j < nseen; j++)
                if (!strcmp(seen[j], s->xattr[i].name)) dup = 1;
            if (dup) continue;
            if (nseen < 256)
                snprintf(seen[nseen++], 64, "%s",
                         s->xattr[i].name);
            need += (uint32_t)strlen(s->xattr[i].name) + 1;
            if (!strncmp(s->xattr[i].name, "trusted.", 8))
                has_trusted = 1;
          } }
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
        uk_mem_direct_write70(k, val_addr, "security.selinux",
               sizeof("security.selinux")); /* phase74 */
        pos = (uint32_t)sizeof("security.selinux");
        if (synth122) { /* ark122 */
            uk_mem_direct_write70(k, val_addr + pos,
                   "user.incfs.size",
                   sizeof("user.incfs.size"));
            pos += (uint32_t)sizeof("user.incfs.size");
        }
        { char seen[256][64]; int nseen = 0;
          for (i = 0; i < s->xattr_cap; i++) {
            int j, dup = 0; uint32_t nl;
            if (!s->xattr[i].used ||
                s->xattr[i].name[0] == '\001' || /* phase63 内部基线名不泄漏 */
                !(ukx_xattr_path_in_group(k, mpath,
                                         s->xattr[i].path) ||
                  (alias122[0] &&
                   !strcmp(s->xattr[i].path, alias122))) ||
                !strcmp(s->xattr[i].name, "security.selinux"))
                continue;
            for (j = 0; j < nseen; j++)
                if (!strcmp(seen[j], s->xattr[i].name)) dup = 1;
            if (dup) continue;
            if (nseen < 256)
                snprintf(seen[nseen++], 64, "%s",
                         s->xattr[i].name);
            nl = (uint32_t)strlen(s->xattr[i].name) + 1;
            uk_mem_direct_write70(k, val_addr + pos, s->xattr[i].name, nl); /* phase74 */
            pos += nl;
          } }
        return (int32_t)need;
    }
    { int e_ = vm_str(k, name_addr, name, sizeof(name));
      if (e_) return e_; /* BC3: 坏 name 指针 EFAULT */ }
    if (!name[0]) return -UK_EINVAL;
    if (mode == 0 || mode == 3) { /* boot phase6 ro set/remove EROFS */
        int re_ = uk_mount_ro_check_mpath(k, mpath);
        if (re_) return re_;
    }
    /* ark123: incfs 伪文件只读生成面 set/remove EROFS,
     * 不落幻影登记 (get/list 存在面见入口拦截) */
    if ((mode == 0 || mode == 3) &&
        uk_incfs_pseudo_mpath123(k, mpath))
        return -UK_EROFS;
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
    if (!strcmp(name, "security.selinux")) {
        char skey[UK_PATH_CAP];
        if (!strncmp(mpath, "\001ukhostxattr", 12))
            return ukx_secore_synthetic(k, mode, mpath,
                                        val_addr, size, flags);
        /* phase64: 余名认合成键显式标 (见上助手) */
        if (ukx_secore_synth_key(k, mpath, skey, sizeof(skey))) {
            if (mode == 1 || mode == 3)
                return ukx_secore_synthetic(k, mode, skey,
                                            val_addr, size, flags);
            if (mode == 0 && (flags & 1)) return -UK_EEXIST;
            if (mode == 0) {
                int32_t r = uk_secore_xattr(k, mode, mpath,
                                            val_addr, size, flags);
                if (r == 0) {
                    int idx = ukx_xattr_idx(s, skey,
                                            "security.selinux", 0);
                    if (idx >= 0) s->xattr[idx].used = 0;
                }
                return r;
            }
        }
        return uk_secore_xattr(k, mode, mpath, val_addr, size, flags);
    }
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
    /* ark122: incfs 三名形状校验 (仅 incfs 上下文;
     * backing 预登记 generic 面不变) */
    { char alias122[UK_PATH_CAP]; uint64_t fsz122 = 0;
      int reg122 = 0;
      int inc122 = (!strcmp(name, "user.incfs.id") ||
                    !strcmp(name, "user.incfs.size") ||
                    !strcmp(name, "user.incfs.metadata")) &&
                   uk_incfs_xattr122(k, mpath, alias122,
                                     sizeof(alias122),
                                     &fsz122, &reg122);
      if (inc122 && mode == 0 &&
          !strcmp(name, "user.incfs.id")) {
          uint32_t j;
          if (size != 32) return -UK_EINVAL;
          if (uk_mem_check(k, val_addr, size, 1))
              return -UK_EFAULT;
          for (j = 0; j < 32; j++) {
              char c = (char)k->mem[val_addr + j];
              if (!((c >= '0' && c <= '9') ||
                    (c >= 'a' && c <= 'f') ||
                    (c >= 'A' && c <= 'F')))
                  return -UK_EINVAL;
          }
      }
      if (inc122 && mode == 0 &&
          !strcmp(name, "user.incfs.size")) {
          int64_t v122;
          if (size != 8) return -UK_EINVAL;
          if (uk_mem_check(k, val_addr, size, 1))
              return -UK_EFAULT;
          memcpy(&v122, k->mem + val_addr, 8);
          if (v122 < 0) return -UK_EINVAL;
      }
      idx = ukx_xattr_find(k, mpath, name); /* guest phase61 */
      if (idx < 0 && inc122 && alias122[0])
          idx = ukx_xattr_idx(s, alias122, name, 0);
      if (mode == 1 && idx < 0 && inc122 && reg122 &&
          !strcmp(name, "user.incfs.size")) {
          uint8_t vb[8]; int j;
          if (size && size < 8) return -UK_ERANGE;
          for (j = 0; j < 8; j++)
              vb[j] = (uint8_t)(fsz122 >> (8 * j));
          if (size && vm_write(k, val_addr, vb, 8))
              return -UK_EFAULT;
          return 8;
      } }
    if (mode == 0) { /* set */
        if (size > 256) return -UK_EINVAL;
        if ((flags & 1) && idx >= 0) return -UK_EEXIST;      /* CREATE */
        if ((flags & 2) && idx < 0) return -UKX_ENODATA;     /* REPLACE */
        if (flags & ~3u) return -UK_EINVAL;
        if (uk_mem_check(k, val_addr, size, 1)) return -UK_EFAULT;
        /* guest phase61: 本名条目必建 (idx 或为组员条目) */
        idx = ukx_xattr_idx(s, mpath, name, 0);
        if (idx < 0) idx = ukx_xattr_idx(s, mpath, name, 1);
        if (idx < 0) return -UK_ENOSPC;
        /* guest phase60: 校验全过后下层 copy-up (失败
         * set 不复制), 使 xattr 随 persist meta 跨重启。 */
        { int32_t cfi = ukx_xattr_copyup(k, mpath);
          (void)cfi; }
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
        ukx_xattr_group_sync(k, mpath, name, s->xattr[idx].val,
                             size, 0); /* phase30 同 inode */
        /* rootfs-boot phase27: 成功 set 无条件 ATTRIB 面
         * (同值亦然) + ctime 更新; 下层文件未 copy-up
         * 时 fi<0 无面登记。 */
        uk_file_touch(k, uk_file_find(k, mpath), 4);
        /* guest phase60: xattr 行即时落 meta (同 selinux 面) */
        ukx_xattr_meta(k, uk_file_find(k, mpath), mpath);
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
    /* guest phase60: 删除亦 copy-up 下层 + meta 落盘,
     * 防跨重启已删 xattr 复活。 */
    (void)ukx_xattr_copyup(k, mpath);
    s->xattr[idx].used = 0;
    { int own = ukx_xattr_idx(s, mpath, name, 0);
      if (own >= 0) s->xattr[own].used = 0; } /* guest phase61 */
    ukx_xattr_group_sync(k, mpath, name, NULL, 0, 1); /* phase30 */
    uk_file_touch(k, uk_file_find(k, mpath), 4); /* phase27 */
    ukx_xattr_meta(k, uk_file_find(k, mpath), mpath);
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
/* rootfs-boot phase62: hostfile fd xattr 专用解析 (不改
 * ukx_fd_path 其它面)。打开名已删/被覆盖/whiteout 时按
 * 下层身份认同身份上层条目 (隐藏/余名), 无条目认身份
 * 合成键; 名仍活照旧打开名。 */
static int ukx_fd_xattr_path(uk_kernel *k, uint32_t fd,
                             char *mpath, size_t cap) {
    uk_hostfile *h; struct stat st; uint32_t i;
    int32_t hidden = -1, any = -1;
    int e = ukx_fd_path(k, fd, mpath, cap);
    if (e) return e;
    if (k->fds[fd].kind != UK_FD_HOSTFILE) return 0;
    h = &k->hostfiles[k->fds[fd].obj];
    if (h->is_dir || h->gen) return 0;
    if (!h->dir_deleted && !h->name_replaced &&
        !uk_persist_whiteouted(k, h->guest))
        return 0;
    if (!h->host[0] ||
        ((h->snap_mode & 0170000u) == 0120000u
             ? lstat(h->host, &st) : stat(h->host, &st)) != 0 ||
        (!S_ISREG(st.st_mode) && !S_ISLNK(st.st_mode)))
        return 0; /* rootfs-boot phase65 */
    for (i = 0; i < UK_NFILE; i++) {
        if (!k->files[i].used || !k->files[i].lower_ino ||
            k->files[i].lower_ino != (uint64_t)st.st_ino ||
            k->files[i].lower_dev != (uint64_t)st.st_dev)
            continue;
        if (any < 0) any = (int32_t)i;
        if (!strncmp(k->files[i].path, "\001ukunlinked", 11))
            hidden = (int32_t)i;
    }
    if (hidden >= 0 || any >= 0) {
        snprintf(mpath, cap, "%s",
                 k->files[hidden >= 0 ? hidden : any].path);
        return 0;
    }
    return ukx_hostfile_xattr_key(k, h, mpath, cap) ? 0 : 0;
}
/* syscall_fail phase120: RWF_NOWAIT 普通文件/目录面
 * 判定 (宿主 preadv2/pwritev2 实测恒 -EOPNOTSUPP,
 * pipe/devnull/zero 照常)。FILE 认普通/目录 mode,
 * HOSTFILE 认 is_dir/普通 snap (snap 未钉非目录按
 * 下层普通文件), DIR 恒真。只放行不变。 */
static int ukx_fd_regular120(uk_kernel *k, uint32_t fd) {
    uk_fd *f;
    if (fd >= UK_NFD || !k->fds[fd].used) return 0;
    f = &k->fds[fd];
    if (f->kind == UK_FD_DIR) return 1;
    if (f->kind == UK_FD_FILE && f->file < UK_NFILE &&
        k->files[f->file].used) {
        uint32_t mt = k->files[f->file].mode & 0170000u;
        /* 无类型位占位 mode (0660 等) 为普通文件面 */
        return !mt || mt == 0100000u || mt == 0040000u;
    }
    if (f->kind == UK_FD_HOSTFILE && f->obj >= 0 &&
        f->obj < UK_NHOSTF && k->hostfiles[f->obj].used) {
        uint32_t mt = k->hostfiles[f->obj].snap_mode & 0170000u;
        return k->hostfiles[f->obj].is_dir || !mt ||
               mt == 0100000u || mt == 0040000u;
    }
    return 0;
}
/* syscall_fail phase123: inotify/signalfd/eventfd
 * NOWAIT 专属 errno (宿主 preadv2/pwritev2 实测:
 * inotify 读 NOWAIT 恒 -EOPNOTSUPP 有事件亦然,
 * signalfd 空读 preadv2 -EINVAL (flags0 同, 有
 * pending 照读), eventfd 写 NOWAIT -EOPNOTSUPP;
 * timerfd 空读 NOWAIT -EAGAIN 归 would-block 面)。
 * strict123=1 为 preadv2 面 (signalfd 空读不论
 * flags), uring 面只 NOWAIT 时同判。len0 调用方
 * 先行回 0 不入此。只放行不变。 */
static int32_t ukx_nowait_special123(uk_kernel *k, uint32_t fd,
                                     int is_write, uint32_t flags,
                                     int strict123) {
    uk_fd *f;
    if (fd >= UK_NFD || !k->fds[fd].used) return 0;
    f = &k->fds[fd];
    if (!is_write && (flags & 8u) && f->kind == UK_FD_INOTIFY)
        return -95; /* phase123 inotify NOWAIT */
    if (!is_write && f->kind == UK_FD_SIGNALFD &&
        (strict123 || (flags & 8u)) &&
        !(uk_poll_rev(k, f, NULL) & 0x19u))
        return -UK_EINVAL; /* phase123 signalfd 空读 */
    if (is_write && (flags & 8u) && f->kind == UK_FD_EVENTFD)
        return -95; /* phase123 eventfd 写 NOWAIT */
    return 0;
}
/* preadv/pwritev 共用: 逐 iovec 调 pread64/pwrite64 (67/68),
 * offset -1 走当前文件偏移形态由 readv/writev 承接。 */
static int32_t ukx_preadv(uk_kernel *k, int is_write, uint32_t fd,
                          uint32_t iov, uint32_t iovcnt,
                          uint32_t off_lo, uint32_t flags) {
    uint32_t i, total = 0, want120 = 0, saved_flags120 = 0;
    uint64_t (*snap)[2];
    /* syscall_fail phase120: 校验序对齐宿主实测 —
     * 坏 fd 先 EBADF (含 len0), 坏 offset EINVAL,
     * 总长 0 回 0 不验 flags, APPEND|NOAPPEND 并存
     * EINVAL, 未知位 (0x40 起) EOPNOTSUPP 非旧面
     * EINVAL, APPEND/NOAPPEND 接受 (旧面 flags>0xf
     * 恒 EINVAL 误拒), NOWAIT 普通文件/目录
     * EOPNOTSUPP (旧面照常读写)。只放行不变。 */
    if (fd >= UK_NFD || !k->fds[fd].used) return -UK_EBADF;
    if ((int32_t)off_lo < -1) return -UK_EINVAL; /* BB3 */
    /* syscall_fail phase79: iovcnt 上限 16 -> UIO_MAXIOV
     * 1024 (旧面 WRITEV/READV/preadv2 17+ 段恒 EINVAL,
     * 与真内核分叉), snap 改堆分配随 iovcnt。 */
    if (iovcnt > 1024) return -UK_EINVAL;
    if (uk_mem_check(k, iov, iovcnt * 16u, 1)) return -UK_EFAULT;
    snap = malloc(iovcnt ? (size_t)iovcnt * 16u : 16u);
    if (!snap) return -UK_ENOMEM;
    memcpy(snap, k->mem + iov, iovcnt * 16u);
    for (i = 0; i < iovcnt; i++)
        want120 += snap[i][1] > 0x7fffffffu ? 0x7fffffffu
                                            : (uint32_t)snap[i][1];
    if (!want120) { free(snap); return 0; } /* phase120 */
    if ((flags & 0x30u) == 0x30u) { free(snap); return -UK_EINVAL; }
    if (flags & ~0x3fu) { free(snap); return -95; } /* EOPNOTSUPP */
    if ((flags & 8u) && ukx_fd_regular120(k, fd)) {
        free(snap); return -95; /* phase120 NOWAIT 普通文件 */
    }
    { int32_t e123 = ukx_nowait_special123(k, fd, is_write,
                                           flags, 1);
      if (e123) { free(snap); return e123; } } /* syscall_fail phase123 preadv2 面 */
    /* syscall_fail phase120: NOWAIT 非普通面
     * would-block 先行 -EAGAIN (pipe 空读旧面内层
     * 阻塞等数据); 就绪面照常逐段。只放行不变。 */
    if ((flags & 8u) &&
        !(uk_poll_rev(k, &k->fds[fd], NULL) &
          (is_write ? 0x1cu : 0x19u))) {
        free(snap); return -UK_EAGAIN;
    }
    /* syscall_fail phase120: APPEND 写临时置 O_APPEND
     * 位 (内层 write/pwrite 追加忽略 offset), NOAPPEND
     * 写临时清位 (抵消 O_APPEND 按 offset), 毕恢复
     * 原 flags 不残留。读面两位无语义接受。 */
    saved_flags120 = k->fds[fd].flags;
    if (is_write && (flags & 0x10u)) k->fds[fd].flags |= 0x400u;
    if (is_write && (flags & 0x20u)) k->fds[fd].flags &= ~0x400u;
    for (i = 0; i < iovcnt; i++) {
        uint64_t base = snap[i][0], len = snap[i][1]; int32_t r;
        uint32_t save[9];
        if (!len) continue;
        if (base > UK_MEM || len > UK_MEM || base + len > UK_MEM) {
            int32_t rr79 = total ? (int32_t)total : -UK_EFAULT;
            k->fds[fd].flags = saved_flags120; /* phase120 */
            free(snap); return rr79; } /* phase79 */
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
        if (r < 0) { int32_t rr79 = total ? (int32_t)total : r;
            k->fds[fd].flags = saved_flags120; /* phase120 */
            free(snap); return rr79; } /* phase79 */
        total += (uint32_t)r;
        if ((uint32_t)r < len) break;
    }
    k->fds[fd].flags = saved_flags120; /* phase120 */
    free(snap); /* phase79 */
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
/* SELinux 可执行机制 phase73: 通用直写回单源写零触
 * 标记 (io_uring CQE/环 tail/perf read/fanotify/uffd/
 * bpf 等全部 ukx_gwrite/ukx_wr32 调用点同源收口, 写回
 * 非零被非零页计数掩盖面不专项)。只放行。 */
static int ukx_gwrite(uk_kernel *k, uint32_t addr, const void *src,
                      uint32_t n) {
    if (uk_mem_check(k, addr, n, 2)) return -1;
    memcpy(k->mem + addr, src, n);
    uk_pg_touch_direct70(k->pg_state, k->maps, addr, n); /* phase73 */
    return 0;
}
static uint32_t ukx_rd32(uk_kernel *k, uint32_t addr) {
    uint32_t v = 0;
    if (!uk_mem_check(k, addr, 4, 1)) memcpy(&v, k->mem + addr, 4);
    return v;
}
static void ukx_wr32(uk_kernel *k, uint32_t addr, uint32_t v) {
    if (!uk_mem_check(k, addr, 4, 2)) {
        memcpy(k->mem + addr, &v, 4);
        uk_pg_touch_direct70(k->pg_state, k->maps, addr, 4); /* phase73 */
    }
}

/* ---- fanotify: mark 快照差分事件, read 投递 metadata+fd ---- */
static void ukx_fan_push_ex(uk_kernel *k, int idx, uint64_t mask,
                            int32_t file, int perm) {
    uk_extra_state *s = uk_extra(k); int pos;
    if (s->fan[idx].qlen >= UK_NFANQ - 1) {
        /* 末槽保留 FAN_Q_OVERFLOW (file=-1), 其后事件丢弃 */
        if (s->fan[idx].qlen == UK_NFANQ - 1) {
            pos = (s->fan[idx].qhead + s->fan[idx].qlen) % UK_NFANQ;
            s->fan[idx].q[pos].mask = 0x4000; /* FAN_Q_OVERFLOW */
            s->fan[idx].q[pos].file = -1;
            s->fan[idx].q[pos].pid = k->cur_pid;
            s->fan[idx].q[pos].perm = 0;
            s->fan[idx].qlen++;
        }
        return;
    }
    pos = (s->fan[idx].qhead + s->fan[idx].qlen) % UK_NFANQ;
    s->fan[idx].q[pos].mask = mask;
    s->fan[idx].q[pos].file = file;
    s->fan[idx].q[pos].pid = k->cur_pid;
    s->fan[idx].q[pos].perm = perm;
    s->fan[idx].qlen++;
}
/* intercept phase120: 同路径多类 (inode/mount/
 * filesystem, phase119 分槽) mark 同位通知事件合并
 * 一投。旧面每槽各扫各投, 同一变化重复投递 (三类
 * MODIFY 三条)。真内核同组同对象同 mask 通知合并。
 * 扫描内去重: 键 = mask + 对象路径哈希 (子项事件
 * 用子项全路径, 删两子项 file 同 -1 不误合并; 异
 * mask/异文件不合并)。仅通知面 (perm 走 push_ex
 * 不受影响, phase119 单事件维持); 排空后下次扫描
 * 表重置, 新事件照投。只放行不变。 */
static __thread int ukx_fan_scan_depth120;
static __thread int ukx_fan_scan_idx120;
static __thread int ukx_fan_scan_n120;
static __thread uint64_t ukx_fan_scan_mask120[128];
static __thread uint64_t ukx_fan_scan_key120[128];
static uint64_t ukx_fan_key120(const char *p) {
    uint64_t h = 1469598103934665603ull;
    while (*p) { h ^= (uint8_t)*p++; h *= 1099511628211ull; }
    return h ? h : 1;
}
static void ukx_fan_push(uk_kernel *k, int idx, uint64_t mask,
                         int32_t file, const char *keypath) {
    if (ukx_fan_scan_depth120 && idx == ukx_fan_scan_idx120) {
        uint64_t key = ukx_fan_key120(keypath); int i;
        for (i = 0; i < ukx_fan_scan_n120; i++)
            if (ukx_fan_scan_mask120[i] == mask &&
                ukx_fan_scan_key120[i] == key)
                return; /* intercept phase120: 同位重复合并 */
        if (ukx_fan_scan_n120 < 128) {
            ukx_fan_scan_mask120[ukx_fan_scan_n120] = mask;
            ukx_fan_scan_key120[ukx_fan_scan_n120] = key;
            ukx_fan_scan_n120++;
        }
    }
    ukx_fan_push_ex(k, idx, mask, file, 0);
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

/* intercept phase121: mount/filesystem mark 通知扩
 * 全 fs (phase120 候选1)。旧面通知只扫 mark 路径/
 * 直接子项, 他文件 MODIFY/ATTRIB/CREATE/DELETE 不
 * 投 (perm 面 phase116 已全 fs); 真内核 mount mark
 * 对挂载内任意文件、filesystem mark 对 fs 内任意
 * 文件生成通知 (本模型单 guest fs 同 perm 口径)。
 * 全文件表路径序快照差分: 新 CREATE (目录带
 * ONDIR)、消失 DELETE、MODIFY/ATTRIB 同 phase24/26
 * 判定; mask/ignore 逐位过滤同旧面; 与旧路径面
 * 重叠事件靠 phase120 扫描去重合并一投。快照于
 * 建槽时取 (既存文件不报 CREATE); inode mark 不
 * 扩。只放行不变。 */
static int ukx_fan_all_cmp121(const void *a, const void *b) {
    return strcmp(((const ukx_fan_all121 *)a)->path,
                  ((const ukx_fan_all121 *)b)->path);
}
static int ukx_fan_all_collect121(uk_kernel *k,
        ukx_fan_all121 **outp, int *capp) {
    uk_extra_state *s = uk_extra(k);
    ukx_fan_all121 *out = *outp; int n = 0, i;
    uint32_t fi;
    for (fi = 0; fi < UK_NFILE; fi++) {
        ukx_fan_all121 *e;
        if (!k->files[fi].used) continue;
        /* intercept phase121: 已 unlink 打开文件内部
         * \001ukunlinked 改名条目非 guest 路径, 不入
         * 全 fs 快照 (否则删文件误报内部名 CREATE)。 */
        if (!strncmp(k->files[fi].path, "\001ukunlinked", 11))
            continue;
        if (n >= *capp) {
            *capp = *capp ? *capp * 2 : 256;
            out = (ukx_fan_all121 *)xrealloc(out,
                sizeof(ukx_fan_all121) * (size_t)*capp);
            *outp = out;
        }
        e = &out[n++];
        memset(e, 0, sizeof(*e));
        snprintf(e->path, sizeof(e->path), "%s",
                 k->files[fi].path);
        e->len = k->files[fi].len; e->mode = k->files[fi].mode;
        e->uid = k->files[fi].uid; e->gid = k->files[fi].gid;
        e->mtime_ns = k->files[fi].mtime_ns;
        e->mod_gen = k->files[fi].mod_gen;
        e->attr_gen = k->files[fi].attr_gen;
        e->fi = (int32_t)fi;
        e->xfp = 1469598103934665603ull;
    }
    qsort(out, (size_t)n, sizeof(*out), ukx_fan_all_cmp121);
    /* xattr 指纹单遍 (同 ukx_xattr_fp 表序逐文件累积,
     * 二分定位文件, 免逐文件全表扫描) + guest_label。 */
    for (i = 0; i < s->xattr_cap; i++) {
        ukx_fan_all121 key, *e; const uint8_t *q; uint32_t j;
        if (!s->xattr[i].used || s->xattr[i].name[0] == '\001')
            continue;
        memset(&key, 0, sizeof(key));
        snprintf(key.path, sizeof(key.path), "%s",
                 s->xattr[i].path);
        e = (ukx_fan_all121 *)bsearch(&key, out, (size_t)n,
            sizeof(*out), ukx_fan_all_cmp121);
        if (!e) continue;
        for (q = (const uint8_t *)s->xattr[i].name; *q; q++)
            e->xfp = (e->xfp ^ *q) * 1099511628211ull;
        e->xfp = (e->xfp ^ 0xffu) * 1099511628211ull;
        for (j = 0; j < s->xattr[i].vlen; j++)
            e->xfp = (e->xfp ^ s->xattr[i].val[j]) *
                     1099511628211ull;
        e->xfp = (e->xfp ^ 0xfeu) * 1099511628211ull;
    }
    for (i = 0; i < n; i++) {
        const uint8_t *q;
        for (q = (const uint8_t *)
                 k->files[out[i].fi].guest_label; *q; q++)
            out[i].xfp = (out[i].xfp ^ *q) * 1099511628211ull;
    }
    return n;
}
static void ukx_fan_scan_all121(uk_kernel *k, int idx, int m) {
    uk_extra_state *s = uk_extra(k);
    ukx_fan_all121 *cur = NULL, *snap;
    int cur_cap = 0, ncur, i = 0, j = 0, any_modify = 0;
    uint64_t mask, im; int inew;
    if (!(s->fan[idx].mark[m].mark_flags116 & 0x110u)) return;
    if (!s->fan[idx].mark[m].mask) return;
    mask = s->fan[idx].mark[m].mask;
    im = s->fan[idx].mark[m].ignored_mask;
    inew = s->fan[idx].mark[m].ignored_new;
    snap = s->fan[idx].mark[m].all121;
    ncur = ukx_fan_all_collect121(k, &cur, &cur_cap);
    while (i < s->fan[idx].mark[m].nall121 || j < ncur) {
        int cmp;
        if (j >= ncur) cmp = -1;
        else if (i >= s->fan[idx].mark[m].nall121) cmp = 1;
        else cmp = strcmp(snap[i].path, cur[j].path);
        if (cmp < 0) { /* 消失: DELETE */
            int isdir = (snap[i].mode & 0170000u) == 0040000u;
            if ((mask & 0x200u) && !ukx_fan_ignored(im, inew,
                    0x200u, isdir, 0))
                ukx_fan_push(k, idx, 0x200u |
                    (isdir ? 0x40000000ull : 0), -1, snap[i].path);
            i++;
        } else if (cmp > 0) { /* 新建: CREATE */
            int isdir = (cur[j].mode & 0170000u) == 0040000u;
            if ((mask & 0x100u) && !ukx_fan_ignored(im, inew,
                    0x100u, isdir, 0))
                ukx_fan_push(k, idx, 0x100u |
                    (isdir ? 0x40000000ull : 0), cur[j].fi,
                    cur[j].path);
            j++;
        } else { /* 同路径: MODIFY/ATTRIB 独立判定合并 */
            uint64_t ev = 0, deliver = 0, bit;
            int isdir = (cur[j].mode & 0170000u) == 0040000u;
            if (cur[j].len != snap[i].len ||
                cur[j].mod_gen != snap[i].mod_gen ||
                (cur[j].mtime_ns != snap[i].mtime_ns &&
                 cur[j].attr_gen == snap[i].attr_gen))
                ev |= 0x2;
            if (cur[j].mode != snap[i].mode ||
                cur[j].uid != snap[i].uid ||
                cur[j].gid != snap[i].gid ||
                cur[j].xfp != snap[i].xfp ||
                cur[j].attr_gen != snap[i].attr_gen)
                ev |= 0x4;
            if (ev & 0x2) any_modify = 1;
            for (bit = 0x2; bit <= 0x4; bit <<= 1)
                if ((ev & bit) && (mask & bit) &&
                    !ukx_fan_ignored(im, inew, bit, isdir, 0))
                    deliver |= bit;
            if (deliver)
                ukx_fan_push(k, idx, deliver |
                    (isdir ? 0x40000000ull : 0), cur[j].fi,
                    cur[j].path);
            i++; j++;
        }
    }
    free(snap);
    s->fan[idx].mark[m].all121 = cur;
    s->fan[idx].mark[m].nall121 = ncur;
    s->fan[idx].mark[m].all_cap121 = cur_cap;
    if (any_modify && !s->fan[idx].mark[m].ignored_surv)
        s->fan[idx].mark[m].ignored_mask = 0; /* phase22 */
}
static void ukx_fan_scan(uk_kernel *k, int idx) {
    uk_extra_state *s = uk_extra(k); int m;
    if (idx < 0 || idx >= UK_NFAN || !s->fan[idx].used) return;
    /* intercept phase120: 扫描去重表每扫重置 (上) */
    if (!ukx_fan_scan_depth120) {
        ukx_fan_scan_idx120 = idx; ukx_fan_scan_n120 = 0;
    }
    ukx_fan_scan_depth120++;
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
              if (deliver) ukx_fan_push(k, idx, deliver, fi,
                                        s->fan[idx].mark[m].path); }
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
                                 ? 0x40000000ull : 0), cf, cp);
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
                            uk_file_find(k, cp), cp);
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
                        uk_file_find(k, cp), cp);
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
                ukx_fan_push(k, idx, 0x4u | 0x40000000ull, fi,
                             s->fan[idx].mark[m].path);
            if (child_modify && !s->fan[idx].mark[m].ignored_surv)
                s->fan[idx].mark[m].ignored_mask = 0; /* phase22 */
        }
        ukx_fan_scan_all121(k, idx, m); /* intercept phase121 */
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
    ukx_fan_scan_depth120--; /* intercept phase120 */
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
        /* SELinux phase91: 好前缀装不下整记录先判
         * (空面 EAGAIN 在下, 首坏 EFAULT 不消费不
         * 分配 evfd 免泄漏; 宿主 fanotify 未实测
         * 登记)。只放行。 */
        if (pos + 24 > uk_good_prefix88(k, buf, n, 2))
            return pos ? (int32_t)pos : -UK_EFAULT;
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
                k->fds[evfd].gen = ++k->fd_gen_ctr; /* CVE phase87 */
                if (!k->fds[evfd].gen)
                    k->fds[evfd].gen = ++k->fd_gen_ctr;
            }
        }
        uk_put32(v, 16, (uint32_t)evfd);
        /* intercept phase113: perm 事件投递记 evfd 供
         * response 写面对账 (pending 槽仍在表内)。 */
        if (s->fan[f->obj].q[h].perm > 0 &&
            s->fan[f->obj].q[h].perm <= 16 &&
            s->fan[f->obj].perm[s->fan[f->obj].q[h].perm - 1].used) {
            s->fan[f->obj].perm[s->fan[f->obj].q[h].perm - 1].evfd =
                evfd;
            /* CVE phase90: evfd 身份钉版 (号+gen), response
             * 面复核, 关后同号复用不串判 pending open。 */
            s->fan[f->obj].perm[s->fan[f->obj].q[h].perm - 1].evgen =
                evfd >= 0 ? k->fds[evfd].gen : 0;
        }
        if (ukx_gwrite(k, buf + pos, v, 24)) return -UK_EFAULT;
        pos += 24;
        { int32_t qfile105 = s->fan[f->obj].q[h].file;
          s->fan[f->obj].qhead = (h + 1) % UK_NFANQ;
          s->fan[f->obj].qlen--;
          /* CVE phase105: 事件丢弃 (evfd 分配失败/
           * 条目已无) 且队列是隐藏条目末持有时同
           * 末关口径回收, 不永久泄漏占槽; evfd 已
           * 分配则 proc fd 接力持有不回收。 */
          if (evfd < 0 && qfile105 >= 0 &&
              qfile105 < (int32_t)UK_NFILE) {
              uk_fd tmp105;
              memset(&tmp105, 0, sizeof(tmp105));
              tmp105.used = 1; tmp105.kind = UK_FD_FILE;
              tmp105.file = (uint32_t)qfile105;
              uk_tmpfile_reclaim103(k, &tmp105);
          } }
    }
    if (!pos) return -UK_EAGAIN;
    return (int32_t)pos;
}

/* intercept phase113: fanotify OPEN_PERM 投递/阻塞/pending
 * 对账 (phase112 登记候选1)。openat(56) 前置钩子: 目标
 * inode 被 CONTENT/PRE_CONTENT 组以 OPEN_PERM 标记时生成
 * 事件入组队列、pending 登记 (pid,tid,file), opener 以
 * block_req kind15 阻塞重放 (宿主重放/ sibling waiter 服务
 * 同 pipe/sock 口径); response 写面按 evfd 对账置 verdict,
 * ALLOW 消费 pending 放行真 open, DENY 消费回 -EPERM,
 * 组关闭 outstanding 全 ALLOW。SELinux 只放行不变, DENY
 * 为 guest fanotify 裁决语义非策略拒绝。边界登记:
 * ACCESS_PERM/OPEN_EXEC_PERM/openat2 未接, 目录子项
 * EVENT_ON_CHILD 与 mount/filesystem mark 未区分 (mark
 * 表无类型面, 精确路径 inode 面), DAC 失败面 perm 先行
 * (真内核 do_dentry_open 内 DAC 后), pending 表满 16
 * 放行不阻塞, 信号中断面未专项。 */
/* intercept phase114: perm 核心泛化 (mask,mpath,fi)。
 * OPEN_PERM 0x10000 (openat/openat2 委托同面)、
 * ACCESS_PERM 0x20000 (read63)、OPEN_EXEC_PERM
 * 0x40000 (execve/execveat) 共用 pending 对账/阻塞
 * kind15/response 裁决/组关闭放行; pending 槽记 mask
 * 分账, 同 pid/tid/file 异 mask 不串判。边界登记:
 * pread/readv/sendfile 等读面未接, AT_EXECVE_CHECK
 * 不生成事件, OPEN_PERM-on-exec 回落未建, 目录子项
 * EVENT_ON_CHILD 与 mount/filesystem mark 未区分。 */
/* intercept phase116: perm mark 匹配面区分。精确路径
 * 之外: FAN_MARK_MOUNT/FILESYSTEM mark 对同文件系统
 * 任意文件 (本模型单 guest fs, 合成面 mpath 同面);
 * 目录 mark 带 FAN_EVENT_ON_CHILD(0x08000000) 对立即
 * 子项 (孙项不生成)。ignore 新面子项事件无
 * EVENT_ON_CHILD 位不忽略 (同 ukx_fan_ignored 口径)。
 * 同路径 inode/mount mark 合并一槽为登记边界。 */
/* intercept phase132: 别名同 inode 跨路径标记面。
 * /dev/pts/ptmx 与 /dev/ptmx 同 ptmx inode (5:2);
 * /dev/tty 打开/读解析到 ctty 本体 (pts slave
 * 136:N 或 console 5:1), mark 认 inode 应同事件,
 * 旧面路径精确匹配跨别名全绕过 (探针 phase131
 * 二进制 4/12 红)。现匹配前双面规范化: pts/ptmx
 * ->ptmx, tty->ctty 本体路径 (无 ctty 不变, 维持
 * phase131 mark tty/open tty ENXIO 事件面); 原面
 * 匹配保留 (目录子项/mount/fs 不受规范化牵连)。
 * 只放行, 写/读/删保留。 */
static void uk_fan_perm_canon132(uk_kernel *k,
                                 const char *path132,
                                 char *out132, size_t cap132) {
    uk_proc *p132;
    if (!strcmp(path132, "/dev/pts/ptmx")) {
        snprintf(out132, cap132, "/dev/ptmx"); return;
    }
    if (!strcmp(path132, "/dev/tty") && k &&
        (p132 = uk_cur_proc(k)) && p132->ctty >= 0 &&
        p132->ctty < UK_NTTY && k->ttys[p132->ctty].used) {
        if (k->ttys[p132->ctty].console)
            snprintf(out132, cap132, "/dev/console");
        else if (k->ttys[p132->ctty].pts_no >= 0)
            snprintf(out132, cap132, "/dev/pts/%d",
                     k->ttys[p132->ctty].pts_no);
        else snprintf(out132, cap132, "%s", path132);
        return;
    }
    /* intercept phase151: gen 别名规范形同 stat 单源
     * (self/<pid>/net/mounts), 标记一形打开另一形
     * 同命中; 非别名形原样。 */
    uk_gen_canon151(k, path132, out132, cap132);
}
static int uk_fan_perm_mark_match116(
        const char *mark_path116, uint64_t mark_mask116,
        uint64_t ignored116, int ignored_new116,
        int is_dir116, uint32_t mark_flags116,
        uint64_t mask114, const char *mpath) {
    size_t ml116; int child116 = 0;
    if (!(mark_mask116 & mask114)) return 0;
    if (!strcmp(mark_path116, mpath)) {
        /* 精确面 */
    } else if (mark_flags116 & 0x110u) {
        /* mount/filesystem 全 fs 面 */
    } else if (is_dir116 &&
               (mark_mask116 & 0x08000000ull)) {
        ml116 = strlen(mark_path116);
        if (ml116 == 1 && mark_path116[0] == '/') {
            if (mpath[0] != '/' || !mpath[1] ||
                strchr(mpath + 1, '/')) return 0;
        } else {
            if (strncmp(mpath, mark_path116, ml116) ||
                mpath[ml116] != '/' || !mpath[ml116 + 1] ||
                strchr(mpath + ml116 + 1, '/')) return 0;
        }
        child116 = 1;
    } else return 0;
    if (ignored116 & mask114) {
        if (child116 && ignored_new116 &&
            !(ignored116 & 0x08000000ull))
            return 1; /* 子项 ignore 无 CHILD 位不忽略 */
        return 0;
    }
    return 1;
}
/* intercept phase132: 原面或规范面任一命中 (别名面) */
static int uk_fan_perm_mark_match132(
        uk_kernel *k, const char *mark_path132,
        uint64_t mark_mask132, uint64_t ignored132,
        int ignored_new132, int is_dir132,
        uint32_t mark_flags132, uint64_t mask132,
        const char *mpath132) {
    char cmark132[UK_PATH_CAP], cmpath132[UK_PATH_CAP];
    if (uk_fan_perm_mark_match116(mark_path132, mark_mask132,
            ignored132, ignored_new132, is_dir132,
            mark_flags132, mask132, mpath132)) return 1;
    uk_fan_perm_canon132(k, mark_path132, cmark132,
                         sizeof(cmark132));
    uk_fan_perm_canon132(k, mpath132, cmpath132,
                         sizeof(cmpath132));
    if (!strcmp(cmark132, mark_path132) &&
        !strcmp(cmpath132, mpath132)) return 0;
    return uk_fan_perm_mark_match116(cmark132, mark_mask132,
            ignored132, ignored_new132, is_dir132,
            mark_flags132, mask132, cmpath132);
}
/* intercept phase123: io_uring OPENAT2 perm 分叉收口。
 * 旧面 uring OPENAT2 在 walker 前按原始 dirfd/path
 * 预检 OPEN_PERM (phase117), RESOLVE_IN_ROOT 重根后
 * 标记最终文件绕过、标记重根前原路径误生成。现去
 * raw 预检, 置本标后经内层 openat2 437: walker 算
 * 最终路径 delegate openat 时 phase122 override 钩子
 * 在 internal_depth>0 下同生效 (core/open 两守卫认
 * 本标), 未裁决 -EAGAIN+kind15 武装 perm117 重执
 * 消费 verdict, DENY -EPERM 终局 CQE。标仅包 uring
 * OPENAT2 内层调用, 其余合成号面不变。只放行。 */
static __thread int uk_fan_perm_uring_oa2_123;
/* intercept phase124: open_by_handle_at override 面
 * 内层 openat 同 internal_depth>0 抑制, 标记文件
 * 零 OPEN_PERM 事件绕过 (phase122 登记候选1 专项
 * 坐实); 置本标包内层, override 钩子认 handle
 * 最终路径生成事件, 未裁决 -EAGAIN+kind15 宿主
 * 重放 265 消费 verdict, DENY -EPERM。只放行。 */
static __thread int uk_fan_perm_handle124;
static int uk_fan_perm_core114(uk_kernel *k, uint64_t mask114,
                               const char *mpath, int32_t fi,
                               int32_t *out) {
    uk_extra_state *s = (uk_extra_state *)k->sys_extra;
    uint32_t tid; int i, m, matched = 0, undecided = 0;
    int denied = 0, first_idx = -1, first_slot = -1;
    if (!s || (ukx_internal_depth > 0 &&
               !uk_fan_perm_uring_oa2_123 &&
               !uk_fan_perm_handle124)) return 0; /* phase124 */
    tid = (uk_tls_pid == k->cur_pid && uk_tls_tid)
              ? uk_tls_tid : k->cur_pid;
    for (i = 0; i < UK_NFAN; i++) {
        int slot = -1, have = 0;
        if (!s->fan[i].used || !(s->fan[i].flags & 0xcu)) continue;
        for (m = 0; m < UK_NMARK; m++)
            if (s->fan[i].mark[m].used &&
                uk_fan_perm_mark_match132(k,
                    s->fan[i].mark[m].path,
                    s->fan[i].mark[m].mask,
                    s->fan[i].mark[m].ignored_mask,
                    s->fan[i].mark[m].ignored_new,
                    s->fan[i].mark[m].is_dir,
                    s->fan[i].mark[m].mark_flags116,
                    mask114, mpath)) break;
        if (m == UK_NMARK) continue;
        matched++;
        for (slot = 0; slot < 16; slot++)
            if (s->fan[i].perm[slot].used &&
                s->fan[i].perm[slot].pid == k->cur_pid &&
                s->fan[i].perm[slot].tid == tid &&
                s->fan[i].perm[slot].file == fi &&
                s->fan[i].perm[slot].mask == mask114)
            { have = 1; break; }
        if (!have) {
            for (slot = 0; slot < 16; slot++)
                if (!s->fan[i].perm[slot].used) break;
            if (slot == 16) continue; /* 表满放行登记 */
            memset(&s->fan[i].perm[slot], 0,
                   sizeof(s->fan[i].perm[slot]));
            s->fan[i].perm[slot].used = 1;
            s->fan[i].perm[slot].file = fi;
            s->fan[i].perm[slot].pid = k->cur_pid;
            s->fan[i].perm[slot].tid = tid;
            s->fan[i].perm[slot].evfd = -1;
            s->fan[i].perm[slot].mask = mask114;
            ukx_fan_push_ex(k, i, mask114, fi, slot + 1);
        }
        if (first_idx < 0) { first_idx = i; first_slot = slot; }
        if (s->fan[i].perm[slot].verdict == 2) denied = 1;
        else if (!s->fan[i].perm[slot].verdict) undecided = 1;
    }
    /* CVE phase101: 已关闭组的已裁决 verdict 仍有效。
     * 跨进程 listener 裁决 DENY 后关组退出, 而另一组
     * 未裁决使 opener 未消费本组 verdict; 旧面 core
     * 跳过 !used 组, DENY 丢失 opener 被放行。扫
     * closed101 组同 (pid,tid,file,mask) perm 槽:
     * DENY 并入 denied, ALLOW/outstanding 同消费;
     * 消费清槽在下方全组清扫同面。只放行不变。 */
    { int have_closed101 = 0;
      for (i = 0; i < UK_NFAN; i++) {
          if (s->fan[i].used || !s->fan[i].closed101)
              continue;
          for (m = 0; m < 16; m++)
              if (s->fan[i].perm[m].used &&
                  s->fan[i].perm[m].pid == k->cur_pid &&
                  s->fan[i].perm[m].tid == tid &&
                  s->fan[i].perm[m].file == fi &&
                  s->fan[i].perm[m].mask == mask114) {
                  have_closed101 = 1;
                  if (s->fan[i].perm[m].verdict == 2)
                      denied = 1;
              }
      }
      if (!matched && !have_closed101) return 0;
      if (!matched && undecided) return 0; /* 不可达防御 */
    }
    if (!undecided) {
        for (i = 0; i < UK_NFAN; i++)
            for (m = 0; m < 16; m++)
                if (s->fan[i].perm[m].used &&
                    s->fan[i].perm[m].pid == k->cur_pid &&
                    s->fan[i].perm[m].tid == tid &&
                    s->fan[i].perm[m].file == fi &&
                    s->fan[i].perm[m].mask == mask114)
                    s->fan[i].perm[m].used = 0;
        /* CVE phase106: DENY 消费摘槽后 perm 不再持有,
         * 隐藏条目末持有回收 (ALLOW 面 opener 即将
         * 真 open 本条目, 不回收)。 */
        if (denied) { uk_watch_discard106(k, fi);
                      *out = -UK_EPERM; return 1; }
        return 0; /* 全 ALLOW: 消费后真 open */
    }
    k->block_req.kind = 15; k->block_req.obj = first_idx;
    k->block_req.options = (uint32_t)first_slot;
    k->block_req.buf = (uint32_t)fi;
    k->block_req.timeout_ms = -1;
    *out = -UK_EAGAIN;
    return 1;
}

/* intercept phase133: 合成设备事件身份真面单源。
 * phase131 身份 mode 恒 0666 (怕 pre125 DAC 抑制
 * nobody 面事件), evfd fstat 与 console/slave 真
 * 0620、chmod/chown 后 dev_inode/slave_mode 单源
 * 全分叉 (探针旧二进制 5/12 红)。现身份每次命中
 * 按真面同步 mode/属主/rdev (console/slave 缺省
 * 0620, null/ptmx/tty 缺省 0666, chmod/chown 经
 * dev_inode[0..5,22,23]/tty slave 单源), pre125
 * 对合成面豁免 DAC 抑制 (本体合成 open 不判 DAC,
 * nobody 实测成功, 事件不得被抑制绕过)。只放行,
 * 写/读/删保留。 */
static int uk_fan_perm_synth_path133(const char *path133) {
    static const char *synth133[] = { "/dev/null", "/dev/zero",
        "/dev/full", "/dev/random", "/dev/urandom",
        "/dev/ptmx", "/dev/pts/ptmx", "/dev/tty",
        "/dev/console" };
    size_t j133; const char *q133;
    if (!path133) return 0;
    for (j133 = 0; j133 < sizeof(synth133) / sizeof(synth133[0]);
         j133++)
        if (!strcmp(path133, synth133[j133])) return 1;
    if (strncmp(path133, "/dev/pts/", 9) || !path133[9])
        return 0;
    for (q133 = path133 + 9; *q133; q133++)
        if (*q133 < '0' || *q133 > '9') return 0;
    return 1;
}
static void uk_fan_perm_synth_face133(uk_kernel *k,
                                      const char *path133,
                                      int32_t fi133) {
    int idx133 = uk_chardev_path_idx(
        !strcmp(path133, "/dev/pts/ptmx") ? "/dev/ptmx"
                                          : path133);
    uint32_t ou133, og133;
    if (idx133 >= 0) {
        uk_devnode_owner(k, idx133, &ou133, &og133);
        k->files[fi133].mode =
            0020000u | uk_devnode_mode(k, idx133);
        k->files[fi133].uid = ou133;
        k->files[fi133].gid = og133;
        k->files[fi133].rdev =
            idx133 == 0 ? (1ull << 8) | 3 :
            idx133 == 1 ? (1ull << 8) | 5 :
            idx133 == 2 ? (1ull << 8) | 7 :
            idx133 == 3 ? (1ull << 8) | 8 :
            idx133 == 4 ? (1ull << 8) | 9 :
            idx133 == 5 ? (5ull << 8) | 2 :
            idx133 == 22 ? (5ull << 8) : (5ull << 8) | 1;
        return;
    }
    if (!strncmp(path133, "/dev/pts/", 9) && path133[9]) {
        int sidx133 = uk_pts_lookup(k, atoi(path133 + 9));
        if (sidx133 < 0) return;
        k->files[fi133].mode = 0020000u |
            (k->ttys[sidx133].slave_mode_set
                 ? k->ttys[sidx133].slave_mode & 07777u
                 : 0620u);
        k->files[fi133].uid = k->ttys[sidx133].slave_owner_set
            ? k->ttys[sidx133].slave_uid : k->uid;
        k->files[fi133].gid = k->ttys[sidx133].slave_owner_set
            ? k->ttys[sidx133].slave_gid : k->gid;
        k->files[fi133].rdev =
            (136ull << 8) | (uint64_t)atoi(path133 + 9);
    }
}
/* intercept phase125: 真内核 fsnotify_perm 在
 * do_dentry_open 内, lookup/may_open 先行失败面
 * (DAC EACCES、O_NOFOLLOW 最终链接 ELOOP、
 * O_CREAT|O_EXCL 已存在 EEXIST、目录写 EISDIR)
 * 不生成 OPEN_PERM; 旧钩子在本体前无条件生成,
 * DENY 以 EPERM 冒充先行 errno 且事件误报。
 * 现前置抑制交本体报原 errno。handle 面直达
 * do_dentry_open, O_CREAT|O_EXCL 不经 lookup
 * EEXIST 面, 事件保留 (uk_fan_perm_handle124
 * 区分); handle O_PATH 既有钩子返回不变。
 * 祖先 DAC 失败 ukx_path_guest/expand 已先行
 * 返回零事件 (phase125 钉版)。只放行。 */
static int uk_fan_perm_pre125(uk_kernel *k, int32_t fi,
                              uint32_t flags,
                              const char *guest133) {
    uint32_t type125, want125;
    if (fi < 0) return 1;
    type125 = k->files[fi].mode & 0170000u;
    if ((flags & UK_O_NOFOLLOW) && type125 == 0120000u)
        return 1; /* intercept phase125 ELOOP 面 */
    if (!uk_fan_perm_handle124 &&
        (flags & 0xc0u) == 0xc0u)
        return 1; /* intercept phase125 EEXIST 面 */
    if (type125 == 0040000u && (flags & 3u) != 0)
        return 1; /* intercept phase125 EISDIR 面 */
    /* intercept phase126: O_DIRECTORY 非目录 ENOTDIR
     * 为 lookup/may_open 先行失败 (普通/handle 两面
     * 同), 不生成 OPEN_PERM 交本体报原 errno;
     * 旧钩子生成事件 DENY 以 EPERM 冒充。标记
     * 目录 O_DIRECTORY 照常生成。只放行。 */
    if ((flags & UK_O_DIRECTORY) && type125 != 0040000u)
        return 1; /* intercept phase126 ENOTDIR 面 */
    /* intercept phase129: 特殊文件 (fifo/socket/chr/blk)
     * DAC 同普通文件先行失败面 (宿主实证 socket 0000
     * nobody EACCES 先于 ENXIO); 旧面只判普通文件,
     * 标记特殊文件 DAC 失败误生成 OPEN_PERM, DENY
     * 以 EPERM 冒充 EACCES。只放行。 */
    if (type125 == 0 || type125 == 0100000u ||
        type125 == 0010000u || type125 == 0140000u ||
        type125 == 0020000u || type125 == 0060000u) {
        want125 = (flags & 3u) == 0 ? 4u :
                  (flags & 3u) == 1 ? 2u : 6u;
        if (flags & 0x200u) want125 |= 2u; /* O_TRUNC */
        /* intercept phase133: 合成设备本体 open 不判
         * DAC (nobody 成功), 身份真 mode 不得触发
         * DAC 抑制绕过事件; bind 映射面认 guest。
         * intercept phase134: 合成路径被 bind/tmpfs
         * 盖住时本体认盖住真文件判 DAC, 豁免撤销
         * (uk_synth_covered 同本体口径), 否则 nobody
         * DAC 失败误生成事件。 */
        if (!(type125 == 0020000u &&
              !uk_synth_covered(k, guest133) &&
              (uk_fan_perm_synth_path133(guest133) ||
               uk_fan_perm_synth_path133(k->files[fi].path))) &&
            uk_dac_check(k, fi, want125, 0))
            return 1; /* intercept phase125 DAC 面 */
    }
    return 0;
}
/* intercept phase127: 下层/hostfile 标记文件面。
 * 旧钩子 fi<0 (memfs 无条目, 下层 rootfs 文件/目录)
 * 直接返回零事件, 标记下层文件 OPEN_PERM/
 * ACCESS_PERM/OPEN_EXEC_PERM 全绕过。现 mark 命中
 * 且非 whiteout 时先按下层 stat 做 phase125/126
 * 先行失败抑制 (NOFOLLOW 链接/CREAT|EXCL 已存在/
 * 目录写/O_DIRECTORY 非目录/DAC), 再 copy-up 物化
 * 上层条目作事件 fd 身份 (内容/mode/属主同下层,
 * evfd 读回真内容), 交 core 生成事件。未命中/
 * 先行失败/特殊文件 copy-up 失败回 -1 零事件交
 * 本体。copy-up 副作用仅标记命中面, 未标记下层
 * 打开不物化。只放行, 写/读/删保留。 */
static int32_t uk_fan_perm_lower127(uk_kernel *k,
                                    const char *guest,
                                    const char *mpath,
                                    uint64_t mask127,
                                    uint32_t flags127,
                                    int is_open127) {
    uk_extra_state *s = (uk_extra_state *)k->sys_extra;
    char host127[1024]; struct stat st127;
    int i, m, matched127 = 0;
    if (!s) return -1;
    for (i = 0; i < UK_NFAN && !matched127; i++) {
        if (!s->fan[i].used || !(s->fan[i].flags & 0xcu))
            continue;
        for (m = 0; m < UK_NMARK; m++)
            if (s->fan[i].mark[m].used &&
                uk_fan_perm_mark_match132(k,
                    s->fan[i].mark[m].path,
                    s->fan[i].mark[m].mask,
                    s->fan[i].mark[m].ignored_mask,
                    s->fan[i].mark[m].ignored_new,
                    s->fan[i].mark[m].is_dir,
                    s->fan[i].mark[m].mark_flags116,
                    mask127, mpath)) { matched127 = 1; break; }
    }
    if (!matched127) return -1; /* intercept phase127 未命中面 */
    if (uk_persist_whiteouted(k, guest) ||
        uk_persist_whiteouted(k, mpath)) return -1;
    if (uk_host_resolve(k, guest, host127, sizeof(host127), 0) ||
        lstat(host127, &st127)) return -1;
    if (is_open127) {
        uint32_t type127 = (uint32_t)st127.st_mode & 0170000u;
        if ((flags127 & UK_O_NOFOLLOW) && type127 == 0120000u)
            return -1; /* intercept phase127 ELOOP 面 */
        if (!uk_fan_perm_handle124 &&
            (flags127 & 0xc0u) == 0xc0u) return -1;
        if (type127 == 0040000u && (flags127 & 3u)) return -1;
        if ((flags127 & UK_O_DIRECTORY) && type127 != 0040000u)
            return -1; /* intercept phase127 ENOTDIR 面 */
        /* intercept phase128: fifo/chr/blk 同普通文件
         * DAC 先行失败面。intercept phase129: socket
         * 同面 (宿主实证 0000 nobody EACCES 先于
         * ENXIO, phase128 不判 DAC 口径推翻)。 */
        if (type127 == 0100000u || type127 == 0010000u ||
            type127 == 0140000u || type127 == 0020000u ||
            type127 == 0060000u) {
            uint32_t want127 = (flags127 & 3u) == 0 ? 4u :
                               (flags127 & 3u) == 1 ? 2u : 6u;
            if (flags127 & 0x200u) want127 |= 2u;
            if (uk_lower_dac_check(k, &st127, want127, 0))
                return -1; /* intercept phase127 DAC 面 */
        }
    }
    { int32_t fi128 = uk_overlay_copyup(k, guest, mpath);
      uint32_t type128;
      if (fi128 >= 0) return fi128;
      /* intercept phase128: 下层特殊文件 (fifo/socket/
       * chr/blk) copy-up 恒失败, 标记面零事件绕过
       * OPEN_PERM/OPEN_EXEC_PERM。现物化同类型上层
       * 条目 (mode/属主/rdev/下层身份同下层) 作事件
       * fd 身份, 本体 open 落 memfs 特殊文件面
       * (fifo pipe/socket ENXIO 同真面); whiteout
       * 上方已拒不复活。只放行, 写/读/删保留。 */
      type128 = (uint32_t)st127.st_mode & 0170000u;
      if (type128 != 0010000u && type128 != 0140000u &&
          type128 != 0020000u && type128 != 0060000u)
          return -1;
      fi128 = uk_file_new(k, mpath,
                          uk_label_for_path(k->pol, guest));
      if (fi128 < 0) return -1; /* intercept phase128 特殊面 */
      k->files[fi128].mode =
          type128 | (uint32_t)(st127.st_mode & 07777);
      k->files[fi128].uid = (uint32_t)st127.st_uid;
      k->files[fi128].gid = (uint32_t)st127.st_gid;
      k->files[fi128].rdev = (uint64_t)st127.st_rdev;
      k->files[fi128].lower_dev = (uint64_t)st127.st_dev;
      k->files[fi128].lower_ino = (uint64_t)st127.st_ino;
      return fi128; }
}
/* intercept phase130: 合成设备 (/dev/null/zero/full/
 * random/urandom) 无 memfs 条目、fd kind DEVNULL
 * file=0, 标记 OPEN_PERM/ACCESS_PERM 旧面 fi<0
 * 零事件全绕过 (chr/blk memfs 节点 kind FILE 已
 * 覆盖, phase129 候选钉版)。现 mark 命中时物化
 * 同型 chr 条目 (mode 0666/rdev 同真设备) 作事件
 * fd 身份交 core, 本体 open/read 仍落合成设备面;
 * 未命中不物化。只放行, 写/读/删保留。 */
/* intercept phase135: fd 身份面 (盖住前已打开合成
 * fd 的 ACCESS 读/execveat AT_EMPTY_PATH) 认 fd
 * 本体合成 inode, 路径后来被 bind/tmpfs 盖住不
 * 影响已打开 fd——phase134 盖住检查无条件回 -1
 * 使标记合成面读全绕过 ACCESS_PERM。fd135=1 时
 * 跳过盖住检查; 路径面 (open/exec 路径) 仍 phase134
 * 口径。mark 盖住后打在盖住真文件上时 mpath 为
 * 盖住真路径, 与合成 mpath 不匹配不误生成。 */
static int32_t uk_fan_perm_synth130x(uk_kernel *k,
                                    const char *guest,
                                    const char *mpath,
                                    uint64_t mask130,
                                    int fd135) {
    uk_extra_state *s = (uk_extra_state *)k->sys_extra;
    static const struct { const char *p; uint64_t rdev; }
        synth130[] = {
        { "/dev/null", (1ull << 8) | 3 },
        { "/dev/zero", (1ull << 8) | 5 },
        { "/dev/full", (1ull << 8) | 7 },
        { "/dev/random", (1ull << 8) | 8 },
        { "/dev/urandom", (1ull << 8) | 9 },
        /* intercept phase131: ptmx/tty/console 同合成面
         * (旧面 fi<0 零事件全绕过 OPEN/ACCESS/EXEC) */
        { "/dev/ptmx", (5ull << 8) | 2 },
        { "/dev/pts/ptmx", (5ull << 8) | 2 },
        { "/dev/tty", (5ull << 8) | 0 },
        { "/dev/console", (5ull << 8) | 1 } };
    int i, m; size_t j; int32_t fi130;
    uint64_t rdev131 = 0;
    if (!s) return -1;
    /* intercept phase134: 合成路径被 bind/tmpfs 盖住
     * (uk_synth_covered 同本体 open/stat 口径) 时
     * 本体认盖住真文件/缺席 ENOENT, 不物化合成
     * 身份——旧面 evfd 报 chr 假面且 synth_face
     * 覆写盖住真条目 mode/属主/rdev, 缺席面误
     * 生成事件。回 -1 交 file_find/lower127 真面。 */
    if (!fd135 && uk_synth_covered(k, guest)) return -1;
    for (j = 0; j < sizeof(synth130) / sizeof(synth130[0]); j++)
        if (!strcmp(guest, synth130[j].p)) break;
    if (j < sizeof(synth130) / sizeof(synth130[0]))
        rdev131 = synth130[j].rdev;
    else if (!strncmp(guest, "/dev/pts/", 9) && guest[9] &&
             strcmp(guest, "/dev/pts/ptmx")) {
        /* intercept phase131: pts slave 动态编号面;
         * 不存在编号 lookup 先行 ENOENT 不生成事件,
         * 存在才物化 (rdev 136:N 同真 devpts) */
        const char *q131 = guest + 9; long no131 = 0;
        while (*q131 >= '0' && *q131 <= '9') {
            no131 = no131 * 10 + (*q131 - '0');
            if (no131 > 65535) return -1;
            q131++;
        }
        if (*q131 || q131 == guest + 9) return -1;
        if (uk_pts_lookup(k, (int)no131) < 0) return -1;
        rdev131 = (136ull << 8) | (uint64_t)no131;
    } else return -1;
    for (i = 0; i < UK_NFAN; i++) {
        if (!s->fan[i].used || !(s->fan[i].flags & 0xcu))
            continue;
        for (m = 0; m < UK_NMARK; m++)
            if (s->fan[i].mark[m].used &&
                uk_fan_perm_mark_match132(k,
                    s->fan[i].mark[m].path,
                    s->fan[i].mark[m].mask,
                    s->fan[i].mark[m].ignored_mask,
                    s->fan[i].mark[m].ignored_new,
                    s->fan[i].mark[m].is_dir,
                    s->fan[i].mark[m].mark_flags116,
                    mask130, mpath)) goto matched130;
    }
    return -1; /* intercept phase130 未命中面 */
matched130:
    { char canon132[UK_PATH_CAP];
      /* intercept phase132: 别名共用规范事件身份
       * (mpath 与 guest 同形时; bind 映射面不越界) */
      uk_fan_perm_canon132(k, guest, canon132,
                           sizeof(canon132));
      if (!strcmp(mpath, guest) && strcmp(canon132, guest)) {
          fi130 = uk_file_find(k, canon132);
          if (fi130 < 0) {
              fi130 = uk_file_new(k, canon132,
                                  uk_label_for_path(k->pol,
                                                    canon132));
              if (fi130 < 0) return -1;
          }
          /* intercept phase133: 别名身份真面随规范本体
           * 同步 (mode/属主/rdev, 既有条目亦刷新) */
          uk_fan_perm_synth_face133(k, canon132, fi130);
          return fi130;
      } }
    fi130 = uk_file_find(k, mpath);
    if (fi130 < 0) {
        fi130 = uk_file_new(k, mpath,
                            uk_label_for_path(k->pol, guest));
        if (fi130 < 0) return -1;
    }
    /* intercept phase133: 身份真面同步 (bind 映射面
     * mpath!=guest 亦按 guest 单源; rdev131 与真面
     * 同值, face 内单源重算) */
    (void)rdev131;
    uk_fan_perm_synth_face133(k, guest, fi130);
    return fi130;
}
/* intercept phase135: 路径面入口 (fd135=0) */
static int32_t uk_fan_perm_synth130(uk_kernel *k,
                                    const char *guest,
                                    const char *mpath,
                                    uint64_t mask130) {
    return uk_fan_perm_synth130x(k, guest, mpath, mask130, 0);
}
/* intercept phase149: gen 物化身份真元数据单源。
 * 旧面 phase147/148 物化恒 mode 0444/属主 0, 与
 * stat 路径面 (uk_f_stat 生成面) 分叉: evfd fstat
 * 见 sysctl 0644、shadow 0640 root:shadow、io
 * 0400 全报 0444/0/0 (探针 phase149 先红坐实)。
 * 现同 stat 口径: /proc io/syscall/mountstats
 * 0400; /etc 与可写生成面 (selinux/sysctl/power/
 * kernel/psi/cgroup/idmap/oom_adj/loginuid) 及
 * sched 0644; 余 0444; 合成 etc 名单再经
 * uk_netview_synth_meta 覆盖 (shadow/gshadow
 * 0640 gid42、dbus machine-id 0444)。属主默认
 * 0/0 同 stat 生成面。只放行, 写/读/删保留。 */
static void uk_fan_gen_meta149(uk_kernel *k,
                               const char *guest,
                               uint32_t *mode149,
                               uint32_t *uid149,
                               uint32_t *gid149) {
    size_t l149 = strlen(guest);
    *uid149 = 0; *gid149 = 0;
    if (!strncmp(guest, "/proc/", 6) &&
        ((l149 > 9 && !strcmp(guest + l149 - 3, "/io")) ||
         (l149 > 14 && !strcmp(guest + l149 - 8, "/syscall")) ||
         (l149 > 17 &&
          !strcmp(guest + l149 - 11, "/mountstats"))))
        *mode149 = 0100400u;
    else if (!strncmp(guest, "/etc/", 5) ||
             uk_secore_writable(guest) ||
             uk_sysctl_writable(guest) ||
             uk_power_writable(guest) ||
             uk_kernel_writable(guest) ||
             uk_psi_writable(guest) ||
             uk_cgroup_writable(guest) ||
             uk_idmap_writable(guest) ||
             uk_oom_adj_writable(guest) ||
             uk_loginuid_writable(guest) ||
             (!strncmp(guest, "/proc/", 6) && l149 > 12 &&
              !strcmp(guest + l149 - 6, "/sched")))
        *mode149 = 0100644u;
    else
        *mode149 = 0100444u;
    (void)uk_netview_synth_meta(k, guest, mode149,
                                uid149, gid149);
}
/* intercept phase150: gen 物化身份 ino/nlink/时间
 * 同步。旧面 evfd fstat ino=0x10000+创建 gen 与
 * 路径 stat ino=1/statx ino=210 三面分叉, 时间为
 * 物化创建时刻与路径面墙钟口径不一。现 link_grp
 * 置 uk_gen_ino150(guest)-0x10000 使 uk_file_ino
 * 与 stat/statx 单源同值, nlink=1 同路径面, 三
 * 时间每次命中刷新为当前墙钟同路径面 (直赋不增
 * attr_gen, 身份刷新不冒充 guest 属性变更投
 * ATTRIB)。只放行, 写/读/删保留。 */
static void uk_fan_gen_ident150(uk_kernel *k,
                                const char *guest,
                                int32_t fi150) {
    struct timespec ts150;
    k->files[fi150].link_grp =
        (uint32_t)(uk_gen_ino151(k, guest) - 0x10000ull); /* intercept phase151 */
    k->files[fi150].nlink = 1;
    uk_now_real(k, &ts150);
    k->files[fi150].atime_s = ts150.tv_sec;
    k->files[fi150].atime_ns = ts150.tv_nsec;
    k->files[fi150].mtime_s = ts150.tv_sec;
    k->files[fi150].mtime_ns = ts150.tv_nsec;
    k->files[fi150].ctime_s = ts150.tv_sec;
    k->files[fi150].ctime_ns = ts150.tv_nsec;
}
/* intercept phase148: HOSTFILE gen 内容 (procfs 生成面)
 * 打开/执行路径面。旧钩子 fi 解析只认合成设备/memfs/
 * 下层, gen 路径 (/proc/version 等) 无条目、下层解析
 * 亦无, 标记 OPEN_PERM/OPEN_EXEC_PERM 零事件全绕过
 * (探针 phase148 先红坐实; phase147 只修读面)。
 * 现 mark 命中且 uk_procfs_gen 单源判定为生成面时
 * 物化普通文件身份 (mode 0444/属主 0, 内容同 gen
 * 每次命中刷新, evfd 读回真内容) 交 core; 未命中/
 * 非生成面 (含挂载盖住 uk_procfs_gen 回 -1) 不物化。
 * 打开先行失败面同本体 gen 分支抑制不生成事件:
 * O_DIRECTORY ENOTDIR、O_CREAT|O_EXCL EEXIST、
 * selinuxfs 只读写打开 EACCES、/proc 只读生成面
 * 写/截断 EACCES、sysctl 无 CAP_SYS_ADMIN 写打开
 * EACCES、合成元数据 DAC EACCES; /etc 等写打开
 * 回落 copy-up 面不物化维持登记。只放行, 写/读/删
 * 保留。 */
static int32_t uk_fan_perm_gen148(uk_kernel *k,
                                  const char *guest,
                                  const char *mpath,
                                  uint64_t mask148,
                                  uint32_t flags148,
                                  int is_open148) {
    uk_extra_state *s = (uk_extra_state *)k->sys_extra;
    int i, m, matched148 = 0, gl148;
    char *gen148; int32_t fi148;
    if (!s) return -1;
    for (i = 0; i < UK_NFAN && !matched148; i++) {
        if (!s->fan[i].used || !(s->fan[i].flags & 0xcu))
            continue;
        for (m = 0; m < UK_NMARK; m++)
            if (s->fan[i].mark[m].used &&
                uk_fan_perm_mark_match132(k,
                    s->fan[i].mark[m].path,
                    s->fan[i].mark[m].mask,
                    s->fan[i].mark[m].ignored_mask,
                    s->fan[i].mark[m].ignored_new,
                    s->fan[i].mark[m].is_dir,
                    s->fan[i].mark[m].mark_flags116,
                    mask148, mpath)) { matched148 = 1; break; }
    }
    if (!matched148) return -1; /* intercept phase148 未命中面 */
    gen148 = (char *)xmalloc(131072);
    gl148 = uk_procfs_gen(k, guest, gen148, 131072);
    if (gl148 < 0 && gl148 != -95 && gl148 != -22) {
        free(gen148); return -1;
    }
    if (is_open148) {
        int pre148 = 0;
        if (flags148 & UK_O_DIRECTORY) pre148 = 1;
        if (!uk_fan_perm_handle124 &&
            (flags148 & 0xc0u) == 0xc0u) pre148 = 1;
        if (gl148 >= 0 && (flags148 & 3u) &&
            uk_secore_is_core_path(guest) &&
            !uk_secore_writable(guest)) pre148 = 1;
        if (gl148 >= 0 && !(flags148 & UK_O_PATH) &&
            ((flags148 & 3u) || (flags148 & 0x200u)) &&
            uk_proc_gen_ro12(guest)) pre148 = 1;
        if (gl148 >= 0 && (flags148 & 3u) &&
            !strncmp(guest, "/proc/sys/", 10)) {
            uk_proc *cp148 = uk_cur_proc(k);
            if (cp148 && !uk_has_cap(cp148, 21)) pre148 = 1;
        }
        if (gl148 >= 0 && !(flags148 & UK_O_PATH)) {
            uint32_t mm148, mu148, mg148;
            if (uk_netview_synth_meta(k, guest, &mm148,
                                      &mu148, &mg148)) {
                uk_proc *cp148 = uk_cur_proc(k);
                uint32_t want148 = (flags148 & 3u) == 0 ? 4u :
                    (flags148 & 3u) == 1 ? 2u : 6u;
                uint32_t bits148, i148;
                if (flags148 & 0x200u) want148 |= 2u;
                if (cp148 && !uk_has_cap(cp148, 1) &&
                    !(uk_has_cap(cp148, 2) && want148 == 4u)) {
                    if (uk_p_fsuid(cp148) == mu148)
                        bits148 = (mm148 >> 6) & 7u;
                    else if (uk_p_fsgid(cp148) == mg148)
                        bits148 = (mm148 >> 3) & 7u;
                    else {
                        bits148 = mm148 & 7u;
                        for (i148 = 0;
                             i148 < cp148->ngroups && i148 < 32;
                             i148++)
                            if (cp148->groups[i148] == mg148) {
                                bits148 = (mm148 >> 3) & 7u;
                                break;
                            }
                    }
                    if ((bits148 & want148) != want148)
                        pre148 = 1;
                }
            }
        }
        if ((flags148 & 3u) &&
            (!strncmp(guest, "/etc/", 5) ||
             !strcmp(guest, "/var/lib/dbus/machine-id") ||
             !strcmp(guest, "/usr/share/keyrings/"
                            "ubuntu-archive-keyring.gpg")))
            pre148 = 1; /* intercept phase148 写回落面 */
        if (pre148) { free(gen148); return -1; }
    }
    fi148 = uk_file_find(k, mpath);
    if (fi148 < 0) {
        fi148 = uk_file_new(k, mpath,
                            uk_label_for_path(k->pol, guest));
        if (fi148 < 0) { free(gen148); return -1; }
    }
    uk_fan_gen_meta149(k, guest, &k->files[fi148].mode,
                       &k->files[fi148].uid,
                       &k->files[fi148].gid); /* phase149 */
    uk_fan_gen_ident150(k, guest, fi148); /* intercept phase150 */
    if (gl148 >= 0 &&
        !uk_file_ensure(&k->files[fi148], (uint32_t)gl148)) {
        memcpy(k->files[fi148].data, gen148, (size_t)gl148);
        k->files[fi148].len = (uint32_t)gl148;
    }
    free(gen148);
    return fi148;
}
/* intercept phase114: OPEN_PERM 入口 (openat56, openat2
 * 437 委托 uk_sys_inner 56 同经此面)。 */
static int uk_fan_perm_open113(uk_kernel *k, int32_t *out) {
    uk_extra_state *s = (uk_extra_state *)k->sys_extra;
    char guest[UK_PATH_CAP], mpath[UK_PATH_CAP];
    int32_t fi; int i, m, any114 = 0;
    if (!s || (ukx_internal_depth > 0 &&
               !uk_fan_perm_uring_oa2_123 &&
               !uk_fan_perm_handle124)) return 0; /* phase124 */
    if (k->reg[2] & 0x200000u) return 0; /* O_PATH */
    for (i = 0; i < UK_NFAN && !any114; i++) {
        if (!s->fan[i].used || !(s->fan[i].flags & 0xcu)) continue;
        for (m = 0; m < UK_NMARK; m++)
            if (s->fan[i].mark[m].used &&
                (s->fan[i].mark[m].mask & 0x10000ull)) {
                any114 = 1; break;
            }
    }
    if (!any114) return 0;
    /* intercept phase122: openat2 RESOLVE override 最终
     * 路径与钩子原始解析分叉。walker 已按 RESOLVE_*
     * (IN_ROOT 重根/BENEATH/链接约束) 算出最终路径经
     * oa2_override 委托 openat, 旧钩子按原始 dirfd/path
     * 展开: 标记最终文件不生成事件绕过, 标记重根前
     * 原路径误生成 (DENY 误拒实际另一文件)。现认
     * override 最终路径 (剥 phase94 尾形后缀同 case56,
     * 不消费 valid, 本体仍用); open_by_handle_at 同
     * override 面 (旧面 reg1=0 解析失败零事件) 一并
     * 对齐。walker 已跟随最终链接 (NOFOLLOW/CREAT|EXCL
     * 除外), 再展开幂等; CREAT|EXCL 最终链接本体
     * EEXIST 不生成事件。 */
    if (k->oa2_override_valid) {
        size_t l122;
        snprintf(guest, sizeof(guest), "%s", k->oa2_override);
        l122 = strlen(guest);
        while (l122 > 1 && guest[l122 - 1] == '/')
            guest[--l122] = 0;
        if (l122 >= 2 && !strcmp(guest + l122 - 2, "/."))
            guest[l122 - 2] = 0;
        else if (l122 >= 3 && !strcmp(guest + l122 - 3, "/.."))
            guest[l122 - 3] = 0;
        if (!guest[0]) snprintf(guest, sizeof(guest), "/");
        uk_memfs_path(k, guest, mpath, sizeof(mpath));
        if (!(k->reg[2] & UK_O_NOFOLLOW) &&
            (k->reg[2] & 0xc0u) != 0xc0u) /* intercept phase125 guest NOFOLLOW 位 */ {
            if (uk_expand_links(k, guest, sizeof(guest), 1, 0,
                                "/", NULL)) return 0;
            uk_memfs_path(k, guest, mpath, sizeof(mpath));
        }
        /* intercept phase133: 合成面优先, 既有身份
         * 条目每次命中刷新真面 (chmod 后不陈旧) */
        fi = uk_fan_perm_synth130(k, guest, mpath,
                                  0x10000ull);
        if (fi < 0) fi = uk_file_find(k, mpath);
        if (fi < 0) /* intercept phase148 gen 打开面 */
            fi = uk_fan_perm_gen148(k, guest, mpath, 0x10000ull, (uint32_t)k->reg[2], 1);
        if (fi < 0) /* intercept phase127 下层标记面 */
            fi = uk_fan_perm_lower127(k, guest, mpath,
                                      0x10000ull,
                                      (uint32_t)k->reg[2], 1);
        if (fi < 0) return 0;
        if ((k->reg[2] & 0xc0u) == 0xc0u &&
            (k->files[fi].mode & 0170000u) == 0120000u)
            return 0; /* intercept phase122 EEXIST 面 */
        if (uk_fan_perm_pre125(k, fi, (uint32_t)k->reg[2], guest))
            return 0; /* intercept phase125 先行失败面 */
        return uk_fan_perm_core114(k, 0x10000ull, mpath, fi,
                                   out);
    }
    if (ukx_path_guest(k, k->reg[0], k->reg[1], mpath,
                       sizeof(mpath), guest, sizeof(guest)))
        return 0;
    if (!(k->reg[2] & UK_O_NOFOLLOW)) { /* intercept phase125 guest NOFOLLOW 位 */
        if (uk_expand_links(k, guest, sizeof(guest), 1, 0, "/",
                            NULL)) return 0;
        uk_memfs_path(k, guest, mpath, sizeof(mpath));
    }
    fi = uk_fan_perm_synth130(k, guest, mpath,
                              0x10000ull); /* phase133 */
    if (fi < 0) fi = uk_file_find(k, mpath);
    if (fi < 0) /* intercept phase148 gen 打开面 */
        fi = uk_fan_perm_gen148(k, guest, mpath, 0x10000ull, (uint32_t)k->reg[2], 1);
    if (fi < 0) /* intercept phase127 下层标记面 */
        fi = uk_fan_perm_lower127(k, guest, mpath, 0x10000ull,
                                  (uint32_t)k->reg[2], 1);
    if (fi < 0) return 0;
    if (uk_fan_perm_pre125(k, fi, (uint32_t)k->reg[2], guest))
        return 0; /* intercept phase125 先行失败面 */
    return uk_fan_perm_core114(k, 0x10000ull, mpath, fi, out);
}
/* intercept phase114: ACCESS_PERM 入口 (read63)。
 * intercept phase115: 读面扩围 pread64(67)/readv(65)/
 * preadv(69)/preadv2(286)/sendfile(71 入=a1)/
 * splice(76 入=a0)/copy_file_range(285 入=a0) 同经
 * ACCESS_PERM 单事件 (iov 面总长为 0 不生成, 坏 iov
 * 表交本体报错; readv 内层逐段 read63 以 suppress115
 * 抑制防双事件, preadv/splice 内层合成号本已抑制)。
 * fd 须普通文件面 (FILE/HOSTFILE), O_PATH/WRONLY/
 * count0 不生成事件交本体; fanotify 事件 fd 本身
 * kind 不同不自触发。 */
static __thread int uk_fan_perm_suppress115;
static __thread int uk_fan_perm_skip138; /* intercept138 */
static int uk_fan_perm_read115(uk_kernel *k, int32_t *out) {
    uk_extra_state *s = (uk_extra_state *)k->sys_extra;
    char mpath[UK_PATH_CAP];
    uk_fd *f; int32_t fi; int i, m, any114 = 0, zero137 = 0;
    uint32_t nr115 = k->reg[8], fd115; uint64_t cnt115;
    int64_t eoff145 = -2; /* intercept phase145 */
    if (!s || ukx_internal_depth > 0) return 0;
    if (uk_fan_perm_suppress115 > 0) return 0;
    switch (nr115) {
    case 61: /* intercept phase136: getdents64 读目录
              * 生成 ACCESS (宿主 inotify 实证 ISDIR|
              * ACCESS, count0 亦投后本体 EINVAL);
              * 旧钩子未接 nr61, 标记目录枚举全绕过
              * ACCESS_PERM。cnt 置 1 哨兵不被 count0
              * 抑制, DENY 先于 EINVAL 同 perm 面。 */
        fd115 = k->reg[0]; cnt115 = 1; break;
    case 63: /* intercept phase142: read 坏 buf 首字节
              * EFAULT 宿主 inotify 无 ACCESS, 守卫
              * 不生成 (旧面事件先于 EFAULT; 只查
              * 首字节, 部分转移面不拦)。 */
        if (k->reg[2] && uk_mem_check(k, k->reg[1], 1, 2))
            return 0;
        fd115 = k->reg[0]; cnt115 = k->reg[2]; break;
    case 67: /* intercept phase141: pread 负偏移
              * EINVAL 宿主 inotify 无 ACCESS, 守卫
              * 不生成 (旧面事件先于 EINVAL)。
              * intercept phase142: 坏 buf 首字节
              * EFAULT 同守卫。 */
        if ((int32_t)k->reg[3] < 0) return 0;
        if (k->reg[2] && uk_mem_check(k, k->reg[1], 1, 2))
            return 0;
        fd115 = k->reg[0]; cnt115 = k->reg[2];
        eoff145 = (int32_t)k->reg[3]; break;
    case 65: case 69: case 286: {
        /* intercept phase137: readv/preadv/preadv2
         * 总长 0 (含 iovcnt 0) 宿主 inotify 实证投
         * ACCESS (目录面 ISDIR|ACCESS 且本体回 0),
         * 与 read/pread count0 不投分化; 旧面总长 0
         * 抑制全绕过。cnt 置 1 哨兵 + zero137 记
         * 总长 0 面 (目录守卫只拦非零)。坏 iov 表
         * 交本体报错不生成。只放行。 */
        uint32_t cap115 = nr115 == 65 ? 16u : 1024u, j115;
        /* intercept phase142: preadv2 坏 flags
         * (位外/APPEND|NOAPPEND 并存) 宿主
         * EOPNOTSUPP/EINVAL inotify 无 ACCESS,
         * 守卫不生成 (旧面事件先于本体错误)。 */
        if (nr115 == 286 &&
            ((k->reg[5] & ~0x3fu) ||
             (k->reg[5] & 0x30u) == 0x30u)) return 0;
        /* intercept phase143: preadv/preadv2 offset
         * < -1 EINVAL 宿主 inotify 无 ACCESS, 守卫
         * 不生成 (-1 当前位成功面不拦)。 */
        if ((nr115 == 69 || nr115 == 286) &&
            (int32_t)k->reg[3] < -1) return 0;
        fd115 = k->reg[0]; cnt115 = 0;
        if (k->reg[2] > cap115) return 0;
        if (k->reg[2] &&
            uk_mem_check(k, k->reg[1], k->reg[2] * 16u, 1))
            return 0;
        /* intercept phase141: 首非零段坏 iov 基址
         * EFAULT 宿主 inotify 无 ACCESS, 守卫不
         * 生成。preadv 负偏移本体成功转移面不
         * 拦 (宿主 EINVAL 分化登记)。 */
        for (j115 = 0; j115 < k->reg[2]; j115++) {
            uint64_t len115, base115;
            memcpy(&len115, k->mem + k->reg[1] + j115 * 16u + 8, 8);
            if (len115) {
                memcpy(&base115, k->mem + k->reg[1] +
                       j115 * 16u, 8);
                if (base115 > 0xffffffffull ||
                    uk_mem_check(k, (uint32_t)base115,
                                 len115 > 0xffffffffull ?
                                 0xffffffffu : (uint32_t)len115,
                                 2))
                    return 0;
            }
            cnt115 += len115;
            if (cnt115) break;
        }
        if (!cnt115) { cnt115 = 1; zero137 = 1; }
        break; }
    case 71: /* intercept phase139: sendfile 坏 out
              * 宿主 inotify 无 ACCESS, 守卫不生成
              * (旧面事件先于 EBADF)。
              * intercept phase140: 坏 offset 指针
              * EFAULT / fifo 源显式 offset ESPIPE
              * 宿主同无 ACCESS, 守卫不生成。 */
        if (k->reg[0] >= UK_NFD ||
            !k->fds[k->reg[0]].used) return 0;
        /* intercept phase142: sendfile 出侧目录
         * EBADF 宿主 inotify 无 ACCESS, 守卫
         * 不生成 (旧面标记入文件事件先投)。 */
        if (k->fds[k->reg[0]].kind == UK_FD_DIR)
            return 0;
        /* intercept phase143: sendfile 出侧 O_APPEND
         * EINVAL / offset 指针值负 EINVAL 宿主
         * inotify 均无 ACCESS, 守卫不生成。 */
        if (k->fds[k->reg[0]].flags & 0x400u) return 0;
        /* intercept phase144: sendfile 出侧 RDONLY/
         * O_PATH/pipe 读端 EBADF 宿主 inotify 无
         * ACCESS, 守卫不生成。 */
        if ((k->fds[k->reg[0]].flags & 0x200000u) ||
            (k->fds[k->reg[0]].flags & 3u) == 0u) return 0;
        if (k->reg[2] && uk_mem_check(k, k->reg[2], 8, 3))
            return 0;
        if (k->reg[2]) { int64_t v143;
            memcpy(&v143, k->mem + k->reg[2], 8);
            if (v143 < 0) return 0; eoff145 = v143; }
        if (k->reg[2] && k->reg[1] < UK_NFD &&
            k->fds[k->reg[1]].used &&
            k->fds[k->reg[1]].kind == UK_FD_PIPE) return 0;
        fd115 = k->reg[1]; cnt115 = k->reg[3]; break; /* count=a3 */
    case 76: /* intercept phase139: splice 坏 flags
              * (~0xf)/坏 out/file->file (无 pipe 侧)
              * 宿主 inotify 无 ACCESS, 守卫同本体
              * EINVAL/EBADF 序不生成 (同 tee phase137)。 */
        if (k->reg[5] & ~0xfu) return 0;
        if (k->reg[2] >= UK_NFD ||
            !k->fds[k->reg[2]].used) return 0;
        if (k->reg[0] >= UK_NFD ||
            !k->fds[k->reg[0]].used) return 0;
        if (k->fds[k->reg[0]].kind != UK_FD_PIPE &&
            k->fds[k->reg[2]].kind != UK_FD_PIPE)
            return 0;
        /* intercept phase142: splice 出侧目录
         * 宿主 EBADF/guest EISDIR inotify 均无
         * ACCESS, 守卫不生成 (旧面标记 fifo
         * 入侧事件先投)。 */
        if (k->fds[k->reg[2]].kind == UK_FD_DIR)
            return 0;
        /* intercept phase144: splice 出侧 RDONLY/
         * O_PATH/pipe 读端 EBADF、出侧 O_APPEND
         * EINVAL 宿主 inotify 均无 ACCESS, 守卫
         * 不生成。同 fd guest 成功转移面不拦
         * (宿主 EINVAL 分化登记)。 */
        if ((k->fds[k->reg[2]].flags & 0x200400u) ||
            (k->fds[k->reg[2]].flags & 3u) == 0u) return 0;
        /* intercept phase140: 显式偏移 pipe 侧
         * ESPIPE / 坏偏移指针 EFAULT 宿主 inotify
         * 无 ACCESS, 守卫同本体序不生成 (uring
         * SPLICE 本体已先 ESPIPE 校验)。 */
        if (k->reg[1] && k->fds[k->reg[0]].kind == UK_FD_PIPE)
            return 0;
        if (k->reg[3] && k->fds[k->reg[2]].kind == UK_FD_PIPE)
            return 0;
        if (k->reg[1] && uk_mem_check(k, k->reg[1], 8, 1))
            return 0;
        if (k->reg[3] && uk_mem_check(k, k->reg[3], 8, 1))
            return 0;
        /* intercept phase143: splice off_in/off_out
         * 指针值负 EINVAL 宿主 inotify 无 ACCESS,
         * 守卫不生成。 */
        if (k->reg[1]) { int64_t v143;
            memcpy(&v143, k->mem + k->reg[1], 8);
            if (v143 < 0) return 0; eoff145 = v143; }
        if (k->reg[3]) { int64_t v143;
            memcpy(&v143, k->mem + k->reg[3], 8);
            if (v143 < 0) return 0; }
        fd115 = k->reg[0]; cnt115 = k->reg[4]; break;
    case 285: /* intercept phase139: copy_file_range
               * flags 非零/坏 out 宿主无 ACCESS。
               * intercept phase140: 坏 off_in/off_out
               * 指针 EFAULT 宿主同无 ACCESS。 */
        if (k->reg[5]) return 0;
        if (k->reg[2] >= UK_NFD ||
            !k->fds[k->reg[2]].used) return 0;
        /* intercept phase141: 同 fd EINVAL / 出侧
         * 目录 EISDIR (guest EBADF) 宿主 inotify
         * 无 ACCESS, 守卫不生成。 */
        if (k->reg[0] == k->reg[2]) return 0;
        if (k->fds[k->reg[2]].kind == UK_FD_DIR)
            return 0;
        if (k->reg[1] && uk_mem_check(k, k->reg[1], 8, 3))
            return 0;
        if (k->reg[3] && uk_mem_check(k, k->reg[3], 8, 3))
            return 0;
        /* intercept phase143: copy_file_range 出侧
         * O_APPEND EBADF / off_in/off_out 指针值负
         * (宿主 EOVERFLOW, guest EINVAL) inotify
         * 均无 ACCESS, 守卫不生成。 */
        if (k->fds[k->reg[2]].flags & 0x400u) return 0;
        /* intercept phase144: copy_file_range 出侧
         * RDONLY/O_PATH EBADF、同 inode 异 fd
         * EINVAL 宿主 inotify 均无 ACCESS, 守卫
         * 不生成。 */
        if ((k->fds[k->reg[2]].flags & 0x200000u) ||
            (k->fds[k->reg[2]].flags & 3u) == 0u) return 0;
        if (k->reg[0] < UK_NFD && k->fds[k->reg[0]].used &&
            k->fds[k->reg[0]].kind == k->fds[k->reg[2]].kind &&
            ((k->fds[k->reg[0]].kind == UK_FD_FILE &&
              k->fds[k->reg[0]].file == k->fds[k->reg[2]].file) ||
             (k->fds[k->reg[0]].kind == UK_FD_HOSTFILE &&
              k->fds[k->reg[0]].obj == k->fds[k->reg[2]].obj)))
            return 0;
        if (k->reg[1]) { int64_t v143;
            memcpy(&v143, k->mem + k->reg[1], 8);
            if (v143 < 0) return 0; eoff145 = v143; }
        if (k->reg[3]) { int64_t v143;
            memcpy(&v143, k->mem + k->reg[3], 8);
            if (v143 < 0) return 0; }
        fd115 = k->reg[0]; cnt115 = k->reg[4]; break;
    case 77: /* intercept phase137: tee 标记 fifo 读
              * 生成 ACCESS (宿主 inotify 实证), 旧钩子
              * 未接 nr77 全绕过 (内层 read 合成号抑制
              * 不投)。len0/坏 flags/坏 out 宿主无
              * ACCESS, 守卫同本体校验序不生成。 */
        if (k->reg[3] & ~0xfu) return 0;
        if (k->reg[1] >= UK_NFD || !k->fds[k->reg[1]].used ||
            k->fds[k->reg[1]].kind != UK_FD_PIPE) return 0;
        /* intercept phase144: tee 出侧 pipe 读端
         * EBADF 宿主 inotify 无 ACCESS, 守卫
         * 不生成。 */
        if ((k->fds[k->reg[1]].flags & 0x200000u) ||
            (k->fds[k->reg[1]].flags & 3u) == 0u) return 0;
        /* intercept phase141: tee 入侧非 pipe
         * (普通文件) EINVAL 宿主 inotify 无
         * ACCESS, 守卫不生成 (旧面标记文件
         * 事件先于 EINVAL)。同 fd 本体成功
         * 转移面不拦, ACCESS 同转移一致。 */
        if (k->reg[0] >= UK_NFD || !k->fds[k->reg[0]].used ||
            k->fds[k->reg[0]].kind != UK_FD_PIPE) return 0;
        fd115 = k->reg[0]; cnt115 = k->reg[2]; break;
    default: return 0;
    }
    if (fd115 >= UK_NFD || !k->fds[fd115].used) return 0;
    if (!cnt115) return 0;
    f = &k->fds[fd115];
    /* intercept phase145: read/pread/sendfile/splice/
     * copy_file_range 有效偏移 >= 文件长 (EOF/超 EOF
     * 零转移 ret 0) 宿主 inotify 无 ACCESS, 守卫不
     * 生成 (旧面标记事件先投)。iovec 家族 EOF 宿主
     * 仍投 ACCESS 不拦; sendfile 入==出 RDWR 成功
     * 转移面不拦。只放行。 */
    if ((nr115 == 63 || nr115 == 67 || nr115 == 71 ||
         nr115 == 76 || nr115 == 285) &&
        f->kind == UK_FD_FILE && f->file < (uint32_t)uk_nfile_cap &&
        k->files[f->file].used) {
        if (eoff145 == -2) eoff145 = f->off;
        if (eoff145 >= (int64_t)k->files[f->file].len)
            return 0;
    }
    /* intercept phase146: 下层 HOSTFILE 普通文件同
     * EOF 零转移面 (intercept phase146; phase145
     * 守卫只 memfs FILE,
     * 下层标记文件 read/pread/sendfile/splice/cfr
     * 超 EOF 旧面事件先投); hostfd fstat 真长判定,
     * 非普通/hostfd 无效不拦交本体。只放行。 */
    if ((nr115 == 63 || nr115 == 67 || nr115 == 71 ||
         nr115 == 76 || nr115 == 285) &&
        f->kind == UK_FD_HOSTFILE && f->obj >= 0 &&
        f->obj < UK_NHOSTF && k->hostfiles[f->obj].used &&
        !k->hostfiles[f->obj].is_dir &&
        k->hostfiles[f->obj].hostfd >= 0) {
        struct stat st146;
        if (eoff145 == -2) eoff145 = f->off;
        if (!fstat(k->hostfiles[f->obj].hostfd, &st146) &&
            S_ISREG(st146.st_mode) &&
            eoff145 >= (int64_t)st146.st_size)
            return 0;
    }
    /* intercept phase147: HOSTFILE gen 内容 (procfs
     * 生成面, hostfd=-1) 同 EOF 零转移面: 有效偏移
     * >= gen_len 不生成 (gen_err 面 gen_len=0 读回
     * errno 同不生成)。只放行。 */
    if ((nr115 == 63 || nr115 == 67 || nr115 == 71 ||
         nr115 == 76 || nr115 == 285) &&
        f->kind == UK_FD_HOSTFILE && f->obj >= 0 &&
        f->obj < UK_NHOSTF && k->hostfiles[f->obj].used &&
        !k->hostfiles[f->obj].is_dir &&
        k->hostfiles[f->obj].gen) {
        if (eoff145 == -2) eoff145 = f->off;
        if (eoff145 >= (int64_t)k->hostfiles[f->obj].gen_len)
            return 0;
    }
    if (f->flags & 0x200000u) return 0;
    if ((f->flags & 3u) == 1u) return 0;
    if (nr115 == 61 || (zero137 && f->kind == UK_FD_DIR)) {
        /* intercept phase137: readv 总长 0 目录面同
         * getdents 身份 (宿主 ISDIR|ACCESS)。
         * intercept phase136: 目录 fd kind DIR, 身份
         * 按打开时绑定条目 (dir_fi+代际, 改名随
         * inode) / 正典路径 / 下层物化同 phase127;
         * 已删目录本体 ENOENT 先行不生成 (phase47
         * 口径), 非 DIR 本体 ENOTDIR 不生成 (宿主
         * getdents 普通文件无 ACCESS 实证)。 */
        uk_hostfile *hf136;
        if (f->kind != UK_FD_DIR || f->obj < 0 ||
            f->obj >= UK_NHOSTF ||
            !k->hostfiles[f->obj].used) return 0;
        hf136 = &k->hostfiles[f->obj];
        if (hf136->dir_deleted ||
            uk_dir_entry_deleted(k, hf136->dir_fi,
                                 hf136->dir_gen))
            return 0;
        if (hf136->dir_fi >= 0 &&
            hf136->dir_fi < (int32_t)UK_NFILE &&
            k->files[hf136->dir_fi].used &&
            k->files[hf136->dir_fi].gen == hf136->dir_gen &&
            (k->files[hf136->dir_fi].mode & 0170000u) ==
                0040000u) {
            fi = hf136->dir_fi;
            snprintf(mpath, sizeof(mpath), "%s",
                     k->files[fi].path);
        } else {
            uk_memfs_path(k, hf136->dir_canon[0] ?
                          hf136->dir_canon : hf136->guest,
                          mpath, sizeof(mpath));
            fi = uk_file_find(k, mpath);
            if (fi < 0)
                fi = uk_fan_perm_lower127(
                    k, hf136->guest, mpath,
                    0x20000ull, 0, 0);
            if (fi < 0) return 0;
        }
    } else if (f->kind == UK_FD_FILE && f->file < UK_NFILE &&
        k->files[f->file].used) {
        /* intercept phase136: read/pread 目录 fd 本体
         * EISDIR, 宿主 inotify 无 ACCESS, 不生成。
         * intercept phase137: readv 总长 0 目录面
         * 宿主投 ISDIR|ACCESS, 不拦。 */
        if (!zero137 &&
            (k->files[f->file].mode & 0170000u) == 0040000u)
            return 0;
        fi = (int32_t)f->file;
        snprintf(mpath, sizeof(mpath), "%s", k->files[fi].path);
    } else if (f->kind == UK_FD_PIPE && f->file < UK_NFILE &&
               k->files[f->file].used &&
               (k->files[f->file].mode & 0170000u) ==
                   0010000u &&
               k->files[f->file].fifo_pipe ==
                   (uint32_t)(f->obj + 1)) {
        /* intercept phase129: 命名 fifo fd kind PIPE,
         * 旧钩子只认 FILE/HOSTFILE, 标记 fifo 读
         * ACCESS_PERM 全绕过。fifo_pipe 关联认节点
         * 本体 (下层 fifo 物化条目同面), 匿名 pipe
         * file=0 无关联不误触发。只放行。 */
        fi = (int32_t)f->file;
        snprintf(mpath, sizeof(mpath), "%s", k->files[fi].path);
    } else if (f->kind == UK_FD_DEVNULL) {
        /* intercept phase130: 合成设备 fd file=0, 按
         * dev 号回路径物化事件身份 (open 面同源);
         * 未标记不物化零事件。只放行。 */
        static const char *dev130[] = { "/dev/null",
            "/dev/zero", "/dev/full", "/dev/random",
            "/dev/urandom" };
        if (f->dev > 4) return 0;
        snprintf(mpath, sizeof(mpath), "%s", dev130[f->dev]);
        fi = uk_fan_perm_synth130x(k, mpath, mpath, 0x20000ull, 1); /* phase135 fd面 */
        if (fi < 0) return 0;
    } else if (f->kind == UK_FD_PTY_MASTER ||
               f->kind == UK_FD_PTY_SLAVE) {
        /* intercept phase131: ptmx/tty/console/pts
         * slave fd 无 memfs 条目, 旧钩子只认 FILE/
         * PIPE/DEVNULL/HOSTFILE, 标记读 ACCESS_PERM
         * 全绕过。按 fd 身份回路径物化事件身份
         * (open 面同源); 未标记不物化零事件。 */
        if (f->kind == UK_FD_PTY_MASTER)
            snprintf(mpath, sizeof(mpath), "/dev/ptmx");
        else if (f->dev == 22)
            snprintf(mpath, sizeof(mpath), "/dev/tty");
        else if (f->dev == 23)
            snprintf(mpath, sizeof(mpath), "/dev/console");
        else if (f->obj >= 0 && f->obj < UK_NTTY &&
                 k->ttys[f->obj].used &&
                 k->ttys[f->obj].pts_no >= 0)
            snprintf(mpath, sizeof(mpath), "/dev/pts/%d",
                     k->ttys[f->obj].pts_no);
        else return 0;
        fi = uk_fan_perm_synth130x(k, mpath, mpath, 0x20000ull, 1); /* phase135 fd面 */
        if (fi < 0) return 0;
    } else if (f->kind == UK_FD_HOSTFILE && f->obj >= 0 &&
               f->obj < UK_NHOSTF && k->hostfiles[f->obj].used &&
               (!k->hostfiles[f->obj].is_dir || zero137)) {
        /* intercept phase137: 下层目录 hostfile 面
         * readv 总长 0 同投 ACCESS。 */
        uk_memfs_path(k, k->hostfiles[f->obj].guest, mpath,
                      sizeof(mpath));
        fi = uk_file_find(k, mpath);
        if (fi < 0) /* intercept phase127 hostfile 标记面 */
            fi = uk_fan_perm_lower127(
                k, k->hostfiles[f->obj].guest, mpath,
                0x20000ull, 0, 0);
        /* intercept phase147: gen 内容 hostfile 无
         * memfs 条目、下层解析亦无, 标记读旧面
         * fi<0 零事件全绕过 ACCESS_PERM (探针
         * /proc/version 正常读无事件)。现 mark
         * 命中时物化普通文件身份 (mode 0444/
         * 属主 0, 内容同 gen 每次命中刷新防陈旧,
         * evfd 读回真内容) 交 core; 未命中不
         * 物化零副作用。只放行, 写/读/删保留。 */
        if (k->hostfiles[f->obj].gen &&
            !k->hostfiles[f->obj].is_dir) {
            int matched147 = 0, i147, m147;
            for (i147 = 0; i147 < UK_NFAN && !matched147;
                 i147++) {
                if (!s->fan[i147].used ||
                    !(s->fan[i147].flags & 0xcu)) continue;
                for (m147 = 0; m147 < UK_NMARK; m147++)
                    if (s->fan[i147].mark[m147].used &&
                        uk_fan_perm_mark_match132(k,
                            s->fan[i147].mark[m147].path,
                            s->fan[i147].mark[m147].mask,
                            s->fan[i147].mark[m147].ignored_mask,
                            s->fan[i147].mark[m147].ignored_new,
                            s->fan[i147].mark[m147].is_dir,
                            s->fan[i147].mark[m147].mark_flags116,
                            0x20000ull, mpath)) {
                        matched147 = 1; break;
                    }
            }
            if (!matched147) return 0;
            if (fi < 0) {
                fi = uk_file_new(k, mpath,
                    uk_label_for_path(k->pol,
                        k->hostfiles[f->obj].guest));
                if (fi < 0) return 0;
            }
            uk_fan_gen_meta149(k, /* intercept phase149 */
                k->hostfiles[f->obj].guest,
                &k->files[fi].mode, &k->files[fi].uid,
                &k->files[fi].gid);
            uk_fan_gen_ident150(k, /* intercept phase150 */
                k->hostfiles[f->obj].guest, fi);
            if (!uk_file_ensure(&k->files[fi],
                    k->hostfiles[f->obj].gen_len)) {
                memcpy(k->files[fi].data,
                       k->hostfiles[f->obj].gen,
                       k->hostfiles[f->obj].gen_len);
                k->files[fi].len =
                    k->hostfiles[f->obj].gen_len;
            }
        }
        if (fi < 0) return 0;
    } else return 0;
    for (i = 0; i < UK_NFAN && !any114; i++) {
        if (!s->fan[i].used || !(s->fan[i].flags & 0xcu)) continue;
        for (m = 0; m < UK_NMARK; m++)
            if (s->fan[i].mark[m].used &&
                (s->fan[i].mark[m].mask & 0x20000ull)) {
                any114 = 1; break;
            }
    }
    if (!any114) return 0;
    return uk_fan_perm_core114(k, 0x20000ull, mpath, fi, out);
}
/* intercept phase115: exec perm mask 选面。同路径有
 * OPEN_EXEC_PERM mark 走 exec 面; 只有 OPEN_PERM
 * mark 时回落投递 OPEN_PERM (exec 打开面); 两者皆无
 * 回 0 不生成。ignored_mask 同 core 口径分账。 */
static uint64_t uk_fan_perm_exec_mask115(uk_kernel *k,
                                         uk_extra_state *s,
                                         const char *mpath) {
    int i, m; uint64_t mask115 = 0;
    for (i = 0; i < UK_NFAN; i++) {
        if (!s->fan[i].used || !(s->fan[i].flags & 0xcu)) continue;
        for (m = 0; m < UK_NMARK; m++) {
            /* intercept phase116: exec 选面同子项/
             * mount/fs 匹配口径。 */
            if (!s->fan[i].mark[m].used) continue;
            if (uk_fan_perm_mark_match132(k,
                    s->fan[i].mark[m].path,
                    s->fan[i].mark[m].mask,
                    s->fan[i].mark[m].ignored_mask,
                    s->fan[i].mark[m].ignored_new,
                    s->fan[i].mark[m].is_dir,
                    s->fan[i].mark[m].mark_flags116,
                    0x40000ull, mpath))
                return 0x40000ull;
            if (uk_fan_perm_mark_match132(k,
                    s->fan[i].mark[m].path,
                    s->fan[i].mark[m].mask,
                    s->fan[i].mark[m].ignored_mask,
                    s->fan[i].mark[m].ignored_new,
                    s->fan[i].mark[m].is_dir,
                    s->fan[i].mark[m].mark_flags116,
                    0x10000ull, mpath))
                mask115 = 0x10000ull;
        }
    }
    return mask115;
}
/* intercept phase114: OPEN_EXEC_PERM 入口
 * (execve221/execveat281)。AT_EXECVE_CHECK 不生成;
 * AT_EMPTY_PATH 认 fd 本体路径; SYMLINK_NOFOLLOW
 * 认链接本体, 余跟随展开。解析失败交 exec 本体。
 * intercept phase115: 只标 OPEN_PERM 回落同面。 */
static int uk_fan_perm_exec114(uk_kernel *k, int32_t *out) {
    uk_extra_state *s = (uk_extra_state *)k->sys_extra;
    char guest[UK_PATH_CAP], mpath[UK_PATH_CAP];
    int32_t fi; int i, m, any114 = 0;
    uint32_t nr = k->reg[8]; uint64_t mask115;
    if (!s || ukx_internal_depth > 0) return 0;
    if (nr == 281 && (k->reg[4] & 0x10000u)) return 0;
    for (i = 0; i < UK_NFAN && !any114; i++) {
        if (!s->fan[i].used || !(s->fan[i].flags & 0xcu)) continue;
        for (m = 0; m < UK_NMARK; m++)
            if (s->fan[i].mark[m].used &&
                (s->fan[i].mark[m].mask & 0x50000ull)) {
                any114 = 1; break;
            }
    }
    if (!any114) return 0;
    if (nr == 281 && (k->reg[4] & 0x1000u)) {
        const char *fp;
        char raw114[UK_PATH_CAP];
        if (vm_str(k, k->reg[1], raw114, sizeof(raw114)))
            return 0;
        if (!raw114[0]) {
            if ((int32_t)k->reg[0] == -100 ||
                k->reg[0] >= UK_NFD || !k->fds[k->reg[0]].used)
                return 0;
            fp = uk_fd_guest_path(k, &k->fds[k->reg[0]]);
            if (!fp || !fp[0]) {
                /* intercept phase135: 合成 fd 无 guest
                 * 路径 (uk_fd_guest_path 回 NULL), 按
                 * fd kind/dev 回合成路径同 read115 面,
                 * 否则 AT_EMPTY_PATH 全绕过。 */
                uk_fd *f135 = &k->fds[k->reg[0]];
                static const char *dev135[] = { "/dev/null",
                    "/dev/zero", "/dev/full", "/dev/random",
                    "/dev/urandom" };
                if (f135->kind == UK_FD_DEVNULL &&
                    f135->dev <= 4)
                    fp = dev135[f135->dev];
                else if (f135->kind == UK_FD_PTY_MASTER)
                    fp = "/dev/ptmx";
                else if (f135->kind == UK_FD_PTY_SLAVE &&
                         f135->dev == 22)
                    fp = "/dev/tty";
                else if (f135->kind == UK_FD_PTY_SLAVE &&
                         f135->dev == 23)
                    fp = "/dev/console";
                else if (f135->kind == UK_FD_PTY_SLAVE &&
                         f135->obj >= 0 && f135->obj < UK_NTTY &&
                         k->ttys[f135->obj].used &&
                         k->ttys[f135->obj].pts_no >= 0) {
                    snprintf(guest, sizeof(guest),
                             "/dev/pts/%d",
                             k->ttys[f135->obj].pts_no);
                    fp = guest;
                } else return 0;
            }
            if (fp != guest)
                snprintf(guest, sizeof(guest), "%s", fp);
            /* intercept phase135: AT_EMPTY_PATH 合成 fd
             * 认 fd 本体路径不经盖住映射 (同 read115
             * fd 面); 盖住后打开的真文件 fd kind 非
             * 合成, 仍走 memfs 映射路径面。 */
            { int fd135 = k->fds[k->reg[0]].kind ==
                      UK_FD_DEVNULL ||
                  k->fds[k->reg[0]].kind == UK_FD_PTY_MASTER ||
                  k->fds[k->reg[0]].kind == UK_FD_PTY_SLAVE;
              if (fd135)
                  snprintf(mpath, sizeof(mpath), "%s", guest);
              else
                  uk_memfs_path(k, guest, mpath, sizeof(mpath));
              mask115 = uk_fan_perm_exec_mask115(k, s, mpath);
              if (!mask115) return 0;
              fi = uk_fan_perm_synth130x(k, guest, mpath,
                                          mask115, fd135); }
            if (fi < 0) fi = uk_file_find(k, mpath);
            if (fi < 0) /* intercept phase148 gen 执行面 */
                fi = uk_fan_perm_gen148(k, guest, mpath, mask115, 0, 0);
            if (fi < 0) /* intercept phase127 下层标记面 */
                fi = uk_fan_perm_lower127(k, guest, mpath,
                                          mask115, 0, 0);
            if (fi < 0) return 0;
            return uk_fan_perm_core114(k, mask115, mpath,
                                       fi, out);
        }
    }
    if (ukx_path_guest(k, nr == 221 ? (uint32_t)-100 : k->reg[0],
                       nr == 221 ? k->reg[0] : k->reg[1], mpath,
                       sizeof(mpath), guest, sizeof(guest)))
        return 0;
    if (!(nr == 281 && (k->reg[4] & 0x100u))) {
        if (uk_expand_links(k, guest, sizeof(guest), 1, 0, "/",
                            NULL)) return 0;
        uk_memfs_path(k, guest, mpath, sizeof(mpath));
    }
    mask115 = uk_fan_perm_exec_mask115(k, s, mpath);
    if (!mask115) return 0;
    fi = uk_fan_perm_synth130(k, guest, mpath,
                              mask115); /* phase133 */
    if (fi < 0) fi = uk_file_find(k, mpath);
    if (fi < 0) /* intercept phase148 gen 执行面 */
        fi = uk_fan_perm_gen148(k, guest, mpath, mask115, 0, 0);
    if (fi < 0) /* intercept phase127 下层标记面 */
        fi = uk_fan_perm_lower127(k, guest, mpath, mask115, 0, 0);
    if (fi < 0) return 0;
    return uk_fan_perm_core114(k, mask115, mpath, fi, out);
}
/* intercept phase113: sibling 线程 kind15 waiter 服务面
 * (同 kind9 phase50 快照重派发口径)。pending 全裁决后
 * 以 opener 上下文重派发 openat (钩子消费 verdict),
 * 结果 pend_wake 唤醒; 未裁决不派发。主线程 waiter 靠
 * 宿主重放自完成不在此代完成。 */
static __thread int uk_fan_perm_servicing113;
static void uk_fan_perm_waiter113(uk_kernel *k, uk_waiter *w) {
    uk_extra_state *s = uk_extra(k);
    uk_arm64_thread_ctx ev;
    uint32_t saved_pid, saved_tls_pid, saved_tls_tid;
    char saved_block[sizeof(k->block_req)];
    int i, m, still;
    if (uk_fan_perm_servicing113) return;
    for (i = 0; i < UK_NFAN; i++)
        for (m = 0; m < 16; m++)
            if (s->fan[i].perm[m].used &&
                s->fan[i].perm[m].pid == w->pid &&
                s->fan[i].perm[m].tid == w->tid &&
                s->fan[i].perm[m].file == (int32_t)w->buf &&
                !s->fan[i].perm[m].verdict)
                return; /* 仍有组未裁决 */
    memset(&ev, 0, sizeof(ev));
    memcpy(ev.x, w->sx, sizeof(ev.x));
    ev.pc = w->spc; ev.sp = w->ssp; ev.tpidr = w->stpidr;
    ev.tid = w->tid; ev.is_main = 0;
    ev.set_clear_child_tid = -1; ev.timeout_ns = -1;
    ev.nwake = 1;
    saved_pid = k->cur_pid;
    saved_tls_pid = uk_tls_pid; saved_tls_tid = uk_tls_tid;
    memcpy(saved_block, &k->block_req, sizeof(saved_block));
    uk_fan_perm_servicing113 = 1;
    uk_svc_thread_inner(k, &ev);
    uk_fan_perm_servicing113 = 0;
    still = ev.result == -UK_EAGAIN && k->block_req.kind == 15;
    for (i = 0; i < UK_NWAIT; i++) {
        uk_waiter *d = &k->waiters[i];
        if (d != w && d->used && d->kind == 15 && d->tid == w->tid)
            d->used = 0;
    }
    memcpy(&k->block_req, saved_block, sizeof(saved_block));
    uk_mm_switch(k, saved_pid);
    uk_proc_switch(k, saved_pid);
    uk_tls_pid = saved_tls_pid; uk_tls_tid = saved_tls_tid;
    if (still) return;
    w->used = 0;
    uk_wake_tid(k, w->tid, ev.result, w->depth, w->pid);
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
        /* SELinux phase75: UFFDIO_COPY 零页标写触 */
        uk_pg_touch_direct70(k->pg_state, k->maps,
                             (uint32_t)dst, (uint32_t)len);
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
        /* SELinux phase75: UFFDIO_ZEROPAGE 标写触 */
        uk_pg_touch_direct70(k->pg_state, k->maps,
                             (uint32_t)start, (uint32_t)len);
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
/* intercept phase106: MSG_RING exec 面在 post84 定义前
 * 跨环投递, 前置声明。只放行不变。 */
static int32_t ukx_cqe_post84(uk_kernel *k, int idx,
                              uint32_t cq_head,
                              uint32_t *cq_tail_p,
                              uint32_t cq_mask,
                              uint64_t user_data, int32_t res,
                              uint32_t flags);
static int ukx_uring_op_supported(uint32_t op) {
    switch (op) {
    case 0: case 1: case 2: case 3: case 4: case 5: case 6:
    case 7: /* syscall_fail phase87 POLL_REMOVE */
    case 8: case 11: case 17: case 24: case 25: case 26: case 27:
    /* syscall_fail phase80 五 opcode */
    case 9: case 10: /* syscall_fail phase81 SENDMSG/RECVMSG */
    case 47: case 48: /* syscall_fail phase82 SEND_ZC/SENDMSG_ZC */
    case 14: /* syscall_fail phase85 ASYNC_CANCEL */
    case 18: case 19: case 21: case 22: case 23: case 30: case 33:
    case 34: case 35: case 36: case 37: case 38: case 39:
    case 40: /* intercept phase106 MSG_RING 本体 */
    case 13: case 16: case 45: /* syscall_fail phase93
        * ACCEPT/CONNECT/SOCKET 落地, probe 同步宣称 */
    case 28: case 29: /* syscall_fail phase94
        * OPENAT2/EPOLL_CTL 落地, probe 同步宣称 */
    case 31: case 32: case 59: /* syscall_fail phase95
        * PROVIDE/REMOVE_BUFFERS/EPOLL_WAIT 落地 */
    case 50: case 51: /* syscall_fail phase96
        * WAITID/FUTEX_WAIT 落地, probe 同步宣称 */
    case 52: case 53: /* syscall_fail phase97
        * FUTEX_WAKE/FUTEX_WAITV 落地, probe 同步 */
    case 46: /* syscall_fail phase103 URING_CMD socket
        * 命令面落地, probe 同步宣称 */
    case 54: /* syscall_fail phase104 FIXED_FD_INSTALL
        * 落地, probe 同步宣称 */
    case 49: /* syscall_fail phase105 READ_MULTISHOT
        * 落地, probe 同步宣称 */
        return 1;
    default: return 0;
    }
}
/* syscall_fail phase83: RECVSEND_FIXED_BUF(4) 校验 —
 * buf_index@40 (u16) 须为已注册 buffer (同 READ_FIXED
 * phase73 口径: 未注册/越界 -EINVAL), 数据面须落在该
 * buffer 区间内否则 -EFAULT。is_msg 时 addr=msghdr*,
 * 逐 iovec 段校验 (msghdr/iov 数组不可读 -EFAULT,
 * iovlen>1024 -EINVAL 同快照口径)。只放行不变。 */
static int32_t ukx_fixed83(uk_kernel *k, int idx,
                           const uint8_t *sqe, uint64_t addr,
                           uint32_t len, int is_msg) {
    uk_extra_state *s = uk_extra(k);
    uint16_t bi; uint64_t bb, bl;
    memcpy(&bi, sqe + 40, 2);
    if (bi >= s->uring[idx].nbuffers) return -UK_EINVAL;
    bb = s->uring[idx].buffers[bi][0];
    bl = s->uring[idx].buffers[bi][1];
    if (!is_msg) {
        if (addr < bb || addr - bb > bl || len > bl - (addr - bb))
            return -UK_EFAULT;
        return 0;
    }
    { uint64_t iov, iovlen, j;
      if (addr > UK_MEM || uk_mem_check(k, (uint32_t)addr, 56, 1))
          return -UK_EFAULT;
      memcpy(&iov, k->mem + addr + 16, 8);
      memcpy(&iovlen, k->mem + addr + 24, 8);
      if (iovlen > 1024) return -UK_EINVAL;
      if (iovlen && (iov > UK_MEM ||
          uk_mem_check(k, (uint32_t)iov, (uint32_t)(iovlen * 16), 1)))
          return -UK_EFAULT;
      for (j = 0; j < iovlen; j++) {
          uint64_t ip, il;
          memcpy(&ip, k->mem + iov + j * 16, 8);
          memcpy(&il, k->mem + iov + j * 16 + 8, 8);
          if (ip < bb || ip - bb > bl || il > bl - (ip - bb))
              return -UK_EFAULT;
      }
      return 0; }
}
/* syscall_fail phase84: pbuf ring 组查找/peek/消费 +
 * RECV_MULTISHOT drain。peek 不消费: tail/head u16 单调
 * 计数差为可用数, 0 回 -ENOBUFS(105), 超 entries 为
 * guest tail 损坏响亮 -EINVAL, 缓冲区不可写 -EFAULT。
 * drain 逐条 MSG_DONTWAIT recv: 成功消费缓冲投
 * F_BUFFER|F_MORE|bid<<16, EOF res0/错误/缓冲耗尽投
 * 终局 CQE (无 F_MORE) 解武装, EAGAIN 无终局保持武装
 * (真内核常驻面, 本面 enter 时服务登记)。EAGAIN 不
 * 登记 block_req (武装等待非阻塞面)。只放行不变。 */
static int ukx_pbuf84_find(uk_kernel *k, int idx, uint16_t bgid) {
    uk_extra_state *s = uk_extra(k); int i;
    for (i = 0; i < 4; i++)
        if (s->uring[idx].pbuf84[i].used &&
            s->uring[idx].pbuf84[i].bgid == bgid) return i;
    return -1;
}
/* syscall_fail phase95: 经典组查找/消费。slot 编码
 * 0..3=pbuf ring 组 (head++), 4..7=经典组 (FIFO 出队
 * 前移)。peek 回退经典组使 BUFFER_SELECT 单发与
 * RECV_MULTISHOT drain 同源消费两类供给。 */
static int ukx_classic95_find(uk_kernel *k, int idx, uint16_t bgid) {
    uk_extra_state *s = uk_extra(k); int i;
    for (i = 0; i < 4; i++)
        if (s->uring[idx].classic95[i].used &&
            s->uring[idx].classic95[i].bgid == bgid) return i;
    return -1;
}
static void ukx_pbuf95_consume(uk_kernel *k, int idx, int slot) {
    uk_extra_state *s = uk_extra(k); int i;
    if (slot < 4) { s->uring[idx].pbuf84[slot].head++; return; }
    slot -= 4;
    if (!s->uring[idx].classic95[slot].used ||
        !s->uring[idx].classic95[slot].n) return;
    for (i = 1; i < s->uring[idx].classic95[slot].n; i++)
        s->uring[idx].classic95[slot].bufs[i - 1] =
            s->uring[idx].classic95[slot].bufs[i];
    if (--s->uring[idx].classic95[slot].n == 0)
        s->uring[idx].classic95[slot].used = 0;
}
static int32_t ukx_pbuf84_peek(uk_kernel *k, int idx, uint16_t bgid,
                               uint64_t *addr_out, uint32_t *len_out,
                               uint16_t *bid_out, int *slot_out) {
    uk_extra_state *s = uk_extra(k);
    int gi = ukx_pbuf84_find(k, idx, bgid);
    uint32_t ring, entries; uint16_t tail, avail; const uint8_t *be;
    if (gi < 0) { /* phase95 经典组回退 */
        int ci = ukx_classic95_find(k, idx, bgid);
        if (ci < 0 || !s->uring[idx].classic95[ci].n)
            return -105; /* -ENOBUFS: 组不存在同无缓冲 */
        *addr_out = s->uring[idx].classic95[ci].bufs[0].addr;
        *len_out = s->uring[idx].classic95[ci].bufs[0].len;
        *bid_out = s->uring[idx].classic95[ci].bufs[0].bid;
        if (!*len_out || *addr_out > UK_MEM ||
            uk_mem_check(k, (uint32_t)*addr_out, *len_out, 2))
            return -UK_EFAULT;
        *slot_out = 4 + ci;
        return 0;
    }
    ring = s->uring[idx].pbuf84[gi].ring_addr;
    entries = s->uring[idx].pbuf84[gi].entries;
    if (ring > UK_MEM || uk_mem_check(k, ring, entries * 16, 1))
        return -UK_EFAULT;
    memcpy(&tail, k->mem + ring + 14, 2);
    avail = (uint16_t)(tail - s->uring[idx].pbuf84[gi].head);
    if (!avail) return -105;
    if (avail > entries) return -UK_EINVAL;
    be = k->mem + ring +
         (s->uring[idx].pbuf84[gi].head & (entries - 1)) * 16;
    memcpy(addr_out, be, 8);
    memcpy(len_out, be + 8, 4);
    memcpy(bid_out, be + 12, 2);
    if (!*len_out || *addr_out > UK_MEM ||
        uk_mem_check(k, (uint32_t)*addr_out, *len_out, 2))
        return -UK_EFAULT;
    *slot_out = gi;
    return 0;
}
/* CVE phase85: 武装 fd 身份校验 — fd 号仍指向武装时
 * 同一条目 (gen 全局唯一, fork 子进程拷贝同 gen 故
 * 共享环子进程 enter 不误伤; SCM 接收新条目 gen 异,
 * 武装终局登记边界)。gen=0 为旧槽/未钉, 按不符处理
 * 终局, 不对未钉身份服务。只放行不变。 */
static int ukx_armed_fd_ok_cve85(uk_kernel *k, int32_t fd,
                                 uint32_t gen) {
    return gen && fd >= 0 && fd < (int32_t)UK_NFD &&
           k->fds[fd].used && k->fds[fd].gen == gen;
}
/* CVE phase89: 注册文件槽解析 — 槽号在表内、槽 fd
 * 活且 gen 与登记时一致才回 fd, 否则 -1 (关后同号
 * 复用/槽空/未钉 gen 均身份不符)。只放行不变。 */
static int32_t ukx_fixed_fd_cve89(uk_kernel *k, int idx,
                                  int32_t slot) {
    uk_extra_state *s = uk_extra(k);
    int32_t fd;
    if (slot < 0 || slot >= s->uring[idx].nfiles) return -1;
    fd = s->uring[idx].files[slot];
    if (fd < 0 || fd >= (int32_t)UK_NFD ||
        !s->uring[idx].file_gens[slot] ||
        !k->fds[fd].used ||
        k->fds[fd].gen != s->uring[idx].file_gens[slot])
        return -1;
    return fd;
}
/* CVE phase86: SQE 快照武装 fd 身份 — 有效 fd 号
 * (FIXED_FILE 经 files[] 解析, 槽被更新指向异号
 * 即身份不符) + gen 双钉; gen=0 未钉按不符终局,
 * 不对未钉身份服务。只放行不变。 */
static int32_t ukx_sqe_eff_fd_cve86(uk_kernel *k, int idx,
                                    const uint8_t *sqe) {
    int32_t fd; memcpy(&fd, sqe + 4, 4);
    if (sqe[1] & 1u) /* IOSQE_FIXED_FILE, CVE phase89 */
        return ukx_fixed_fd_cve89(k, idx, fd);
    return fd;
}
/* CVE phase86: pipe/file 等创建面 fd gen 可为 0
 * (alloc 不盖 gen, 部分创建点未设), 裸钉 0 会使
 * 武装服务恒终局误杀。钉版时给活 fd 盖唯一 gen
 * (fork 拷贝同 gen; 关后同号新条目 gen 0/异值
 * 均不符终局)。只放行不变。 */
static uint32_t ukx_fd_stamp_gen_cve86(uk_kernel *k,
                                       int32_t fd) {
    if (fd < 0 || fd >= (int32_t)UK_NFD ||
        !k->fds[fd].used)
        return 0;
    if (!k->fds[fd].gen) {
        k->fds[fd].gen = ++k->fd_gen_ctr;
        if (!k->fds[fd].gen)
            k->fds[fd].gen = ++k->fd_gen_ctr;
    }
    return k->fds[fd].gen;
}
static void ukx_pin_snapshot_cve86(uk_kernel *k, int idx,
                                   const uint8_t *sqe,
                                   int32_t *fd_out,
                                   uint32_t *gen_out) {
    int32_t fd = ukx_sqe_eff_fd_cve86(k, idx, sqe);
    *fd_out = fd;
    *gen_out = ukx_fd_stamp_gen_cve86(k, fd);
}
static int ukx_snapshot_fd_ok_cve86(uk_kernel *k, int idx,
                                    const uint8_t *sqe,
                                    int32_t pinned_fd,
                                    uint32_t gen) {
    int32_t fd = ukx_sqe_eff_fd_cve86(k, idx, sqe);
    return fd == pinned_fd &&
           ukx_armed_fd_ok_cve85(k, fd, gen);
}
static int ukx_ms84_drain(uk_kernel *k, int idx, int32_t fd,
                          uint16_t bgid, uint32_t msg_flags,
                          uint32_t len_cap, int32_t *res_out,
                          uint32_t *flags_out, int max_out,
                          int *armed) {
    uk_extra_state *s = uk_extra(k); int n = 0;
    *armed = 0;
    while (n < max_out) {
        uint64_t baddr; uint32_t blen, rlen; uint16_t bid;
        int gi; int32_t r; uk_block_req saved84;
        r = ukx_pbuf84_peek(k, idx, bgid, &baddr, &blen, &bid, &gi);
        if (r) { /* 缓冲耗尽/组消失/坏缓冲: 终局 */
            res_out[n] = r; flags_out[n] = 0; n++;
            return n;
        }
        rlen = len_cap && len_cap < blen ? len_cap : blen;
        saved84 = k->block_req;
        r = ukx_inner(k, 207, (uint32_t)fd, (uint32_t)baddr, rlen,
                      msg_flags | 0x40u /* MSG_DONTWAIT */, 0, 0);
        if (r == -UK_EAGAIN) {
            k->block_req = saved84; /* 武装面不登记阻塞 */
            *armed = 1;
            return n;
        }
        if (r > 0) {
            ukx_pbuf95_consume(k, idx, gi); /* phase95 */
            res_out[n] = r;
            flags_out[n] = 1u | 2u | ((uint32_t)bid << 16);
            n++;
            continue;
        }
        /* EOF res0 / 错误: 终局, 缓冲不消费 */
        res_out[n] = r; flags_out[n] = 0; n++;
        return n;
    }
    *armed = 1; /* 本 enter 投递上界, 下 enter 续 drain */
    return n;
}
/* syscall_fail phase112: READ_MS ACCESS_PERM 前置
 * (定义在 intercept phase117 面, 此处前置声明)。 */
static int uk_fan_perm_uring117(uk_kernel *k, uint8_t op117,
        int32_t fd117, uint64_t off117, uint64_t addr117,
        uint32_t len117, uint32_t rwf117, const uint8_t *sqe117,
        int32_t *out117);
/* syscall_fail phase105: READ_MULTISHOT(49) drain —
 * 同 ms84 供给缓冲消费口径: peek 先行 (无缓冲/组消失
 * -ENOBUFS 终局), 就绪判定 uk_poll_rev POLLIN/ERR/HUP
 * (普通文件恒就绪逐条读至 EOF/耗尽, pipe/socket 无
 * 数据保持武装无 CQE), 成功消费投 F_BUFFER|F_MORE|
 * bid<<16, EOF res0/错误终局不消费缓冲。off=-1 当前
 * 位 read(63), off>=0 pread(67) 逐条推进 *off_io 不动
 * 文件位。len_cap 非零为单条上限。只放行不变。 */
static int ukx_read105_drain(uk_kernel *k, int idx, int32_t fd,
                             uint16_t bgid, uint32_t len_cap,
                             uint32_t rwf115,
                             int64_t *off_io, int32_t *res_out,
                             uint32_t *flags_out, int max_out,
                             int *armed) {
    int n = 0;
    *armed = 0;
    while (n < max_out) {
        uint64_t baddr; uint32_t blen, rlen; uint16_t bid;
        int gi; int32_t r; uk_block_req saved105;
        r = ukx_pbuf84_peek(k, idx, bgid, &baddr, &blen, &bid, &gi);
        if (r) { /* 缓冲耗尽/组消失/坏缓冲: 终局 */
            res_out[n] = r; flags_out[n] = 0; n++;
            return n;
        }
        if (fd < 0 || fd >= (int32_t)UK_NFD || !k->fds[fd].used) {
            res_out[n] = -UK_EBADF; flags_out[n] = 0; n++;
            return n;
        }
        if (!(uk_poll_rev(k, &k->fds[fd], NULL) & 0x19u)) {
            /* syscall_fail phase115: RWF_NOWAIT(8)
             * would-block 终局 -EAGAIN 解武装 (旧面
             * drain 不看 rwf, NOWAIT 无数据仍武装
             * 等数据); 缓冲不消费, 已投批保留。
             * rwf=0 保持武装不变。只放行不变。 */
            if (rwf115 & 8u) {
                res_out[n] = -UK_EAGAIN; flags_out[n] = 0;
                n++; return n;
            }
            *armed = 1; /* 无数据保持武装 */
            return n;
        }
        rlen = len_cap && len_cap < blen ? len_cap : blen;
        {
            /* syscall_fail phase112: drain 逐读块前
             * ACCESS_PERM (旧面内层合成读绕过钩子,
             * intercept phase117 未接 READ_MS)。
             * 就绪+有缓冲才生成事件 (无数据武装面
             * 不误报), 未裁决保持武装无 CQE 且缓冲
             * 不消费, DENY 终局 -EPERM, ALLOW 读本块
             * 下块再事件 (每 completion 一读)。block_req kind15 不
             * 残留外层 (武装面同 no-data 口径)。 */
            int32_t pr112; uk_block_req saved112 =
                k->block_req;
            if (uk_fan_perm_uring117(k, 22, fd,
                    (uint64_t)*off_io, 0, rlen, 0, NULL,
                    &pr112)) {
                k->block_req = saved112;
                if (pr112 == -UK_EAGAIN) {
                    *armed = 1; return n;
                }
                res_out[n] = pr112; flags_out[n] = 0;
                n++; return n;
            }
            k->block_req = saved112;
        }
        /* syscall_fail phase120: READ_MS NOWAIT 普通
         * 文件/目录终局 -EOPNOTSUPP (宿主 preadv2
         * 同面, 旧面就绪照读至 EOF); 缓冲不消费。
         * ACCESS_PERM 在前: 未裁决保持武装等裁决
         * (NOWAIT 非数据等待不投 -EAGAIN/-95),
         * DENY -EPERM 先行 (phase112 面维持),
         * ALLOW/无 mark 后 -95。只放行不变。 */
        if ((rwf115 & 8u) && rlen &&
            ukx_fd_regular120(k, (uint32_t)fd)) {
            res_out[n] = -95; flags_out[n] = 0; n++;
            return n;
        }
        saved105 = k->block_req;
        if (*off_io >= 0)
            r = ukx_inner(k, 67, (uint32_t)fd, (uint32_t)baddr,
                          rlen, (uint32_t)*off_io, 0, 0);
        else
            r = ukx_inner(k, 63, (uint32_t)fd, (uint32_t)baddr,
                          rlen, 0, 0, 0);
        if (r == -UK_EAGAIN) {
            k->block_req = saved105; /* 武装面不登记阻塞 */
            /* syscall_fail phase115: poll 就绪后内层
             * 读仍 -EAGAIN (竞态/O_NONBLOCK 面) 同
             * NOWAIT 终局口径, 不武装等数据。 */
            if (rwf115 & 8u) {
                res_out[n] = -UK_EAGAIN; flags_out[n] = 0;
                n++; return n;
            }
            *armed = 1;
            return n;
        }
        if (r > 0) {
            ukx_pbuf95_consume(k, idx, gi);
            if (*off_io >= 0) *off_io += r;
            res_out[n] = r;
            flags_out[n] = 1u | 2u | ((uint32_t)bid << 16);
            n++;
            continue;
        }
        /* EOF res0 / 错误: 终局, 缓冲不消费 */
        res_out[n] = r; flags_out[n] = 0; n++;
        return n;
    }
    *armed = 1; /* 本 enter 投递上界, 下 enter 续 drain */
    return n;
}
/* syscall_fail phase85: ASYNC_CANCEL(14)/SYNC_CANCEL
 * (register 24) 取消 RECV_MULTISHOT 武装面 (旧面 op14
 * 落 default 恒 -EINVAL、register 24 恒 -EINVAL, 武装
 * 终局只靠耗尽/EOF/错误)。cancel_flags: ALL1/FD2/
 * ANY4/FD_FIXED8/USERDATA16/OP32, 未知位/多键并存/
 * FD_FIXED 无 FD 响亮 -EINVAL; 缺省键=user_data(addr),
 * FD 键比武装 fd (FD_FIXED 经 files 表解析, 坏槽
 * -EBADF), ANY 任一, OP 键 opcode (武装皆 RECV27,
 * 他 opcode 无匹配)。无 ALL 只取消首个匹配, ALL 全
 * 取消; 被取消者真删武装槽, user_data 收进 out 表供
 * 调用方逐个投终局 CQE -ECANCELED(125) flags0。
 * 回取消数 (>=0) 或负 errno。只放行不变。 */
static int32_t ukx_cancel85(uk_kernel *k, int idx, uint64_t addr,
                            int32_t fd, uint32_t cflags,
                            uint32_t opcode, uint64_t *out_ud) {
    uk_extra_state *s = uk_extra(k); int i, n = 0, keys;
    if (cflags & ~0x3fu) return -UK_EINVAL;
    keys = !!(cflags & 2u) + !!(cflags & 4u) +
           !!(cflags & 16u) + !!(cflags & 32u);
    if (keys > 1) return -UK_EINVAL;
    if ((cflags & 8u) && !(cflags & 2u)) return -UK_EINVAL;
    if (cflags & 8u) { /* CVE phase89 槽身份复核 */
        fd = ukx_fixed_fd_cve89(k, idx, fd);
        if (fd < 0) return -UK_EBADF;
    }
    for (i = 0; i < 4; i++) {
        int match;
        if (!s->uring[idx].ms84[i].used) continue;
        if (cflags & 4u) match = 1;
        else if (cflags & 2u)
            match = s->uring[idx].ms84[i].fd == fd;
        else if (cflags & 32u)
            /* phase105: OP 键区分 RECV27/READ_MS49 */
            match = opcode ==
                (s->uring[idx].ms84[i].is_read105 ? 49u : 27u);
        else match = s->uring[idx].ms84[i].user_data == addr;
        if (!match) continue;
        out_ud[n++] = s->uring[idx].ms84[i].user_data;
        s->uring[idx].ms84[i].used = 0;
        ukx_armed_copy_release100(k,
            &s->uring[idx].ms84[i].copy100);
        if (!(cflags & 1u)) return n;
    }
    /* syscall_fail phase91: 无 ALL 只取消首个匹配
     * 跨表同口径 (phase85 定版) — ms84 表已取消
     * 一条时不再进 poll87/splice89 表 (旧面两表
     * 循环只 break 内层, ANY/FD 键跨表多取消)。
     * 只放行不变。 */
    if (n && !(cflags & 1u)) return n;
    /* syscall_fail phase87: 取消面扩 POLL_ADD 武装表
     * (OP 键 opcode=6, 其余键同口径; out 表调用方
     * 须 >=8)。只放行不变。 */
    for (i = 0; i < 4; i++) {
        int match;
        if (!s->uring[idx].poll87[i].used) continue;
        if (cflags & 4u) match = 1;
        else if (cflags & 2u)
            match = s->uring[idx].poll87[i].fd == fd;
        else if (cflags & 32u) match = opcode == 6;
        else match = s->uring[idx].poll87[i].user_data == addr;
        if (!match) continue;
        out_ud[n++] = s->uring[idx].poll87[i].user_data;
        s->uring[idx].poll87[i].used = 0;
        ukx_armed_copy_release100(k,
            &s->uring[idx].poll87[i].copy100);
        if (!(cflags & 1u)) break;
    }
    /* syscall_fail phase91: poll87 表已取消一条且
     * 无 ALL 时同上收口, 不再进 splice89 表。 */
    if (n && !(cflags & 1u)) return n;
    /* syscall_fail phase89/90: 取消面扩 SPLICE/TEE
     * 武装表 (OP 键比 SQE opcode 30/33, FD 键比
     * SQE fd — SPLICE 为 out fd、TEE 为 in fd,
     * 其余键同口径; out 表调用方须 >=12)。
     * 只放行不变。 */
    for (i = 0; i < 4; i++) {
        int match; int32_t sfd89; uint64_t sud89;
        if (!s->uring[idx].splice89[i].used) continue;
        memcpy(&sfd89, s->uring[idx].splice89[i].sqe + 4, 4);
        memcpy(&sud89, s->uring[idx].splice89[i].sqe + 32, 8);
        if (cflags & 4u) match = 1;
        else if (cflags & 2u) match = sfd89 == fd;
        else if (cflags & 32u)
            match = opcode ==
                s->uring[idx].splice89[i].sqe[0];
        else match = sud89 == addr;
        if (!match) continue;
        out_ud[n++] = sud89;
        s->uring[idx].splice89[i].used = 0;
        ukx_armed_copy_release100(k,
            &s->uring[idx].splice89[i].copy100);
        ukx_armed_copy_release100(k,
            &s->uring[idx].splice89[i].copy2_100);
        if (!(cflags & 1u)) break;
    }
    /* syscall_fail phase96: 取消面扩 WAITID/
     * FUTEX_WAIT 武装表 (OP 键比 SQE opcode
     * 50/51, FD 键比 SQE fd — WAITID 为 id、
     * FUTEX_WAIT 为 0, 其余键同口径; out 表
     * 调用方须 >=16)。无 ALL 跨表只取消首个
     * 匹配同 phase91 口径。只放行不变。 */
    if (n && !(cflags & 1u)) return n;
    for (i = 0; i < 4; i++) {
        int match; int32_t wfd96; uint64_t wud96;
        if (!s->uring[idx].wait96[i].used) continue;
        memcpy(&wfd96, s->uring[idx].wait96[i].sqe + 4, 4);
        memcpy(&wud96, s->uring[idx].wait96[i].sqe + 32, 8);
        if (cflags & 4u) match = 1;
        else if (cflags & 2u) match = wfd96 == fd;
        else if (cflags & 32u)
            match = opcode ==
                s->uring[idx].wait96[i].sqe[0];
        else match = wud96 == addr;
        if (!match) continue;
        out_ud[n++] = wud96;
        s->uring[idx].wait96[i].used = 0;
        ukx_armed_copy_release100(k,
            &s->uring[idx].wait96[i].copy100);
        if (!(cflags & 1u)) break;
    }
    /* syscall_fail phase99: 取消面扩 EPOLL_WAIT/
     * ACCEPT 武装表 (OP 键比 SQE opcode 59/13,
     * FD 键比 SQE fd — epfd/监听 fd, 其余键同
     * 口径; out 表调用方须 >=20)。无 ALL 跨表
     * 只取消首个匹配同 phase91 口径。只放行。 */
    if (n && !(cflags & 1u)) return n;
    for (i = 0; i < 4; i++) {
        int match; int32_t wfd99; uint64_t wud99;
        if (!s->uring[idx].wait99[i].used) continue;
        memcpy(&wfd99, s->uring[idx].wait99[i].sqe + 4, 4);
        memcpy(&wud99, s->uring[idx].wait99[i].sqe + 32, 8);
        if (cflags & 4u) match = 1;
        else if (cflags & 2u) match = wfd99 == fd;
        else if (cflags & 32u)
            match = opcode ==
                s->uring[idx].wait99[i].sqe[0];
        else match = wud99 == addr;
        if (!match) continue;
        out_ud[n++] = wud99;
        s->uring[idx].wait99[i].used = 0;
        ukx_armed_copy_release100(k,
            &s->uring[idx].wait99[i].copy100);
        if (!(cflags & 1u)) break;
    }
    /* syscall_fail phase100: 取消面扩 CONNECT
     * 武装表 (OP 键比 SQE opcode 16, FD 键比
     * SQE fd — 客户端 fd, 其余键同口径; out 表
     * 调用方须 >=24)。无 ALL 跨表只取消首个
     * 匹配同 phase91 口径。只放行不变。 */
    if (n && !(cflags & 1u)) return n;
    for (i = 0; i < 4; i++) {
        int match; int32_t cfd100; uint64_t cud100;
        if (!s->uring[idx].conn100[i].used) continue;
        memcpy(&cfd100, s->uring[idx].conn100[i].sqe + 4, 4);
        memcpy(&cud100, s->uring[idx].conn100[i].sqe + 32, 8);
        if (cflags & 4u) match = 1;
        else if (cflags & 2u) match = cfd100 == fd;
        else if (cflags & 32u)
            match = opcode ==
                s->uring[idx].conn100[i].sqe[0];
        else match = cud100 == addr;
        if (!match) continue;
        out_ud[n++] = cud100;
        s->uring[idx].conn100[i].used = 0;
        ukx_armed_copy_release100(k,
            &s->uring[idx].conn100[i].copy100);
        if (!(cflags & 1u)) break;
    }
    /* intercept phase118: 取消面扩 perm117 武装表
     * (phase117 登记候选1; 旧面 ASYNC_CANCEL/
     * SYNC_CANCEL 按 user_data/OP/FD 键皆无匹配
     * 回 -ENOENT, 武装只能等裁决)。OP 键比 SQE
     * opcode 22/1/4/18/28, FD 键比 SQE fd (读面
     * 文件 fd/开面 dirfd), 其余键同口径; out 表
     * 调用方须 >=28。取消真删武装槽, 后续裁决
     * 不再完成该请求 (pending 事件 verdict 由
     * fanotify 面正常消费)。无 ALL 跨表只取消
     * 首个匹配同 phase91 口径。只放行不变。 */
    if (n && !(cflags & 1u)) return n;
    for (i = 0; i < 4; i++) {
        int match; int32_t pfd118; uint64_t pud118;
        if (!s->uring[idx].perm117[i].used) continue;
        memcpy(&pfd118, s->uring[idx].perm117[i].sqe + 4, 4);
        memcpy(&pud118, s->uring[idx].perm117[i].sqe + 32, 8);
        if (cflags & 4u) match = 1;
        else if (cflags & 2u) match = pfd118 == fd;
        else if (cflags & 32u)
            match = opcode ==
                s->uring[idx].perm117[i].sqe[0];
        else match = pud118 == addr;
        if (!match) continue;
        out_ud[n++] = pud118;
        s->uring[idx].perm117[i].used = 0;
        ukx_armed_copy_release100(k,
            &s->uring[idx].perm117[i].copy100);
        if (!(cflags & 1u)) break;
    }
    return n;
}
/* intercept phase117: io_uring 读/开面 perm 前置。
 * 旧面 exec 经 ukx_inner 合成号 (internal_depth>0)
 * 绕过 phase113-116 钩子, READ/READV/READ_FIXED/
 * SPLICE 的 ACCESS_PERM 与 OPENAT/OPENAT2 的
 * OPEN_PERM 不生成事件直接完成 (真缺陷)。现按
 * 等价 syscall 形置 reg 复用 read115/open113 单源
 * (子项/mount/fs 匹配同口径); 未裁决回 -EAGAIN+
 * block_req kind15 由 enter 武装 perm117 (SPLICE
 * 走 splice89) 服务重执消费 verdict, DENY 回
 * -EPERM 终局 CQE。SELinux 只放行不变。 */
static int uk_fan_perm_uring117(uk_kernel *k, uint8_t op117,
        int32_t fd117, uint64_t off117, uint64_t addr117,
        uint32_t len117, uint32_t rwf117, const uint8_t *sqe117,
        int32_t *out117) {
    uint32_t save117[9]; int r117;
    if (ukx_internal_depth > 0) return 0;
    /* intercept phase138: 武装 SQE perm 已裁决消费后
     * 内层阻塞重执不再生成第二事件 (同真内核一次
     * permission 检查后等待)。 */
    if (uk_fan_perm_skip138 > 0) return 0;
    memcpy(save117, k->reg, sizeof(save117));
    memset(k->reg, 0, sizeof(save117));
    switch (op117) {
    case 22: case 4: /* READ/READ_FIXED */
        k->reg[8] = (int64_t)off117 < 0 ? 63 : 67;
        k->reg[0] = (uint32_t)fd117;
        k->reg[1] = (uint32_t)addr117; k->reg[2] = len117;
        r117 = uk_fan_perm_read115(k, out117); break;
    case 1: /* READV: len=iovcnt */
        k->reg[8] = 69; k->reg[0] = (uint32_t)fd117;
        k->reg[1] = (uint32_t)addr117; k->reg[2] = len117;
        r117 = uk_fan_perm_read115(k, out117); break;
    case 30: { /* SPLICE: 入 fd 在 splice_fd_in@44 */
        int32_t in117; memcpy(&in117, sqe117 + 44, 4);
        k->reg[8] = 76; k->reg[0] = (uint32_t)in117;
        /* intercept phase139: out fd/flags 同传
         * read115 守卫 (坏 flags/坏 out 无事件)。 */
        k->reg[2] = (uint32_t)fd117;
        k->reg[4] = len117; k->reg[5] = rwf117;
        r117 = uk_fan_perm_read115(k, out117); break; }
    case 33: { /* intercept phase138: TEE fd=in,
                * splice_fd_in@44=out, 同 tee(77) 形复用
                * read115 (len0/坏 flags/坏 out 守卫同
                * phase137); 旧面未接全绕过 ACCESS_PERM。 */
        int32_t out138; memcpy(&out138, sqe117 + 44, 4);
        k->reg[8] = 77; k->reg[0] = (uint32_t)fd117;
        k->reg[1] = (uint32_t)out138; k->reg[2] = len117;
        k->reg[3] = rwf117;
        r117 = uk_fan_perm_read115(k, out117); break; }
    case 18: /* OPENAT: rwf=flags */
        k->reg[8] = 56; k->reg[0] = (uint32_t)fd117;
        k->reg[1] = (uint32_t)addr117; k->reg[2] = rwf117;
        r117 = uk_fan_perm_open113(k, out117); break;
    case 28: { /* OPENAT2: off=open_how*, flags@0 */
        uint64_t how117 = 0;
        if (off117 > UK_MEM ||
            uk_mem_check(k, (uint32_t)off117, 8, 1)) {
            memcpy(k->reg, save117, sizeof(save117));
            return 0; /* 坏 how 交本体报错 */
        }
        memcpy(&how117, k->mem + (uint32_t)off117, 8);
        k->reg[8] = 56; k->reg[0] = (uint32_t)fd117;
        k->reg[1] = (uint32_t)addr117;
        k->reg[2] = (uint32_t)how117;
        r117 = uk_fan_perm_open113(k, out117); break; }
    default:
        memcpy(k->reg, save117, sizeof(save117));
        return 0;
    }
    memcpy(k->reg, save117, sizeof(save117));
    return r117;
}
/* syscall_fail phase121: io_uring READ/WRITE/READV/
 * WRITEV/READ_FIXED/WRITE_FIXED rw_flags 面 (旧面全
 * 忽略: APPEND 写覆盖不追加, NOWAIT 普通文件照常
 * 读写, 未知位静默接受)。口径沿 phase120 宿主
 * preadv2/pwritev2 实测同形 (宿主 io_uring EPERM
 * 不可建登记): 未知位 (~0x3f) uring 面 -EINVAL,
 * APPEND|NOAPPEND 并存 -EINVAL, NOWAIT 普通/目录
 * -EOPNOTSUPP (len0 不验), 坏 fd 先行内层 -EBADF。
 * 写面 APPEND 临时置 O_APPEND/NOAPPEND 临时清位,
 * 毕恢复不残留 (同 phase120 ukx_preadv); 读面两
 * 位无语义接受。只放行不变。 */
/* syscall_fail phase122: READV/WRITEV 有效总长
 * (旧面以 iovcnt 代总长判 NOWAIT, 总长 0 普通文件
 * 误回 -EOPNOTSUPP; 宿主 preadv2 总长 0 NOWAIT 回 0)。
 * iovcnt 超界/iov 不可读回 iovcnt 保旧校验序
 * (内层 EINVAL/EFAULT 面不变)。只放行不变。 */
static uint32_t ukx_iov_total122(uk_kernel *k, uint64_t addr,
                                 uint32_t cnt) {
    uint32_t i, total = 0;
    if (!cnt) return 0;
    if (cnt > 1024 || addr > UK_MEM ||
        uk_mem_check(k, (uint32_t)addr, cnt * 16u, 1))
        return cnt; /* phase122 保旧序 */
    for (i = 0; i < cnt; i++) {
        uint64_t ilen;
        memcpy(&ilen, k->mem + (uint32_t)addr + i * 16u + 8, 8);
        total += ilen > 0x7fffffffu ? 0x7fffffffu
                                     : (uint32_t)ilen;
        if (total > 0x7fffffffu) total = 0x7fffffffu;
    }
    return total;
}
static int32_t ukx_rwf_check121(uk_kernel *k, int32_t fd,
                                uint32_t len, uint32_t rwf,
                                int is_write122) {
    if (fd < 0 || fd >= (int32_t)UK_NFD || !k->fds[fd].used)
        return 0; /* phase121 坏 fd 内层 -EBADF 先行 */
    if (rwf & ~0x3fu) return -UK_EINVAL;
    if ((rwf & 0x30u) == 0x30u) return -UK_EINVAL;
    if ((rwf & 8u) && len && ukx_fd_regular120(k, (uint32_t)fd))
        return -95; /* phase121 NOWAIT 普通文件 */
    /* syscall_fail phase123: uring 面同专属 errno
     * (inotify 读/eventfd 写 NOWAIT -EOPNOTSUPP,
     * signalfd 空读 NOWAIT -EINVAL)。只放行不变。 */
    if (len) {
        int32_t e123 = ukx_nowait_special123(k, (uint32_t)fd,
                                             is_write122, rwf, 0);
        if (e123) return e123;
    }
    /* syscall_fail phase122: NOWAIT 非普通流面
     * would-block 先行 -EAGAIN (pipe/socket/eventfd,
     * 同 phase120 preadv2 口径; 旧面靠内层阻塞面回
     * EAGAIN, enter 重放面有挂等风险)。epoll 等
     * 内层 errno 面 (EINVAL) 不在此列保旧序,
     * EOF/ERR 就绪面照常内层。只放行不变。 */
    if ((rwf & 8u) && len &&
        (k->fds[fd].kind == UK_FD_PIPE ||
         k->fds[fd].kind == UK_FD_SOCK ||
         k->fds[fd].kind == UK_FD_EVENTFD) &&
        !(uk_poll_rev(k, &k->fds[fd], NULL) &
          (is_write122 ? 0x1cu : 0x19u)))
        return -UK_EAGAIN; /* phase122 would-block */
    return 0;
}
static uint32_t ukx_rwf_append121(uk_kernel *k, int32_t fd,
                                  uint32_t rwf) {
    uint32_t saved = k->fds[fd].flags;
    if (rwf & 0x10u) k->fds[fd].flags |= 0x400u;
    if (rwf & 0x20u) k->fds[fd].flags &= ~0x400u;
    return saved; /* phase121 APPEND/NOAPPEND 临时位 */
}
static int32_t ukx_uring_exec(uk_kernel *k, int idx, const uint8_t *sqe) {
    uk_extra_state *s = uk_extra(k);
    uint8_t op = sqe[0], sflags = sqe[1];
    int32_t fd; uint64_t off, addr; uint32_t len, rwf;
    memcpy(&fd, sqe + 4, 4);
    memcpy(&off, sqe + 8, 8);
    memcpy(&addr, sqe + 16, 8);
    memcpy(&len, sqe + 24, 4);
    /* syscall_fail phase72: rw_flags 真布局 @28 (旧面误读
     * @32 与 user_data 重叠, open_flags/poll_events 等
     * 被 user_data 低位污染); 纠正同宿主 io_uring.h。 */
    memcpy(&rwf, sqe + 28, 4);
    /* syscall_fail phase67: SQE personality@42 非零须为
     * REGISTER_PERSONALITY 已注册 id, 未注册/已注销
     * CQE -EINVAL (真内核 io_uring 凭据查找失败面);
     * 0 = 当前凭据。只放行不变。 */
    { uint16_t pers; int pi, found = 0;
      memcpy(&pers, sqe + 42, 2);
      if (pers) {
          for (pi = 0; pi < 16; pi++)
              if (s->uring[idx].pers_ids[pi] == pers) found = 1;
          if (!found) return -UK_EINVAL;
      } }
    /* syscall_fail phase84: SQE flags 面收口 — 已知位
     * FIXED_FILE1/IO_DRAIN2/IO_LINK4/IO_HARDLINK8/ASYNC16/
     * BUFFER_SELECT32/CQE_SKIP_SUCCESS64, 其余位旧面静默
     * 忽略现响亮 -EINVAL; BUFFER_SELECT 仅 RECV(27)/
     * READ_MULTISHOT(49, phase105) 真面 (RECVMSG 供给
     * 缓冲 out 布局未建同拒登记)。同步序
     * 执行满足 DRAIN/ASYNC 语义面。只放行不变。 */
    if (sflags & ~0x7fu) return -UK_EINVAL;
    if ((sflags & 32u) && op != 27 && op != 49)
        return -UK_EINVAL; /* phase105: READ_MS 同真面 */
    { int fixed_slot72 = -1; /* phase72: CLOSE 清槽用 */
    if (sflags & 1) { /* IOSQE_FIXED_FILE, CVE phase89 */
        fixed_slot72 = fd;
        fd = ukx_fixed_fd_cve89(k, idx, fd);
        if (fd < 0) return -UK_EBADF;
    }
    /* intercept phase117: READ/READV/OPENAT perm 前置
     * (READ_FIXED/SPLICE/OPENAT2 在各自校验后同面)。 */
    if (op == 22 || op == 1 || op == 18) {
        int32_t pr117;
        if (uk_fan_perm_uring117(k, op, fd, off, addr, len,
                                 rwf, sqe, &pr117))
            return pr117;
    }
    switch (op) {
    case 0: return 0; /* NOP */
    case 14: return -UK_EINVAL; /* phase85 enter 面 */
    case 49: return -UK_EINVAL; /* phase105 enter 面 */
    case 22: { /* READ, syscall_fail phase121 rwf 面 */
        int32_t e121 = ukx_rwf_check121(k, fd, len, rwf, 0);
        if (e121) return e121;
        if ((int64_t)off < 0)
            return ukx_inner(k, 63, fd, (uint32_t)addr, len, 0, 0, 0);
        return ukx_inner(k, 67, fd, (uint32_t)addr, len,
                         (uint32_t)off, 0, 0); }
    case 23: { /* WRITE, syscall_fail phase121 rwf 面 */
        int32_t e121 = ukx_rwf_check121(k, fd, len, rwf, 1), r121;
        uint32_t saved121;
        if (e121) return e121;
        if (fd < 0 || fd >= (int32_t)UK_NFD || !k->fds[fd].used)
            return ukx_inner(k, 64, fd, (uint32_t)addr, len, 0, 0, 0);
        saved121 = ukx_rwf_append121(k, fd, rwf);
        r121 = (int64_t)off < 0
            ? ukx_inner(k, 64, fd, (uint32_t)addr, len, 0, 0, 0)
            : ukx_inner(k, 68, fd, (uint32_t)addr, len,
                        (uint32_t)off, 0, 0);
        k->fds[fd].flags = saved121; /* phase121 恢复 */
        return r121; }
    case 4: case 5: { /* syscall_fail phase73:
        * READ_FIXED/WRITE_FIXED: buf_index@40 (u16, phase76
        * 纠真布局, 旧面误读 @44 与 splice_fd_in 重叠) 须为
        * 已注册 buffer (REGISTER_BUFFERS/BUFFERS2),
        * addr/len 须落在该 buffer 区间内否则 -EFAULT,
        * off=-1 走当前位 read/write, 否则 pread/pwrite。
        * 未注册/越界 buf_index -EINVAL。只放行不变。 */
        uint16_t bi; uint64_t bb, bl;
        memcpy(&bi, sqe + 40, 2); /* phase76 */
        if (bi >= s->uring[idx].nbuffers) return -UK_EINVAL;
        bb = s->uring[idx].buffers[bi][0];
        bl = s->uring[idx].buffers[bi][1];
        if (addr < bb || addr - bb > bl || len > bl - (addr - bb))
            return -UK_EFAULT;
        if (op == 4) { /* intercept phase117 */
            int32_t pr117;
            if (uk_fan_perm_uring117(k, op, fd, off, addr,
                                     len, rwf, sqe, &pr117))
                return pr117;
        }
        { /* syscall_fail phase121 rwf 面同 READ/WRITE */
          int32_t e121 = ukx_rwf_check121(k, fd, len, rwf, op == 5), r121;
          uint32_t saved121 = 0;
          if (e121) return e121;
          if (op == 5 && fd >= 0 && fd < (int32_t)UK_NFD &&
              k->fds[fd].used)
              saved121 = ukx_rwf_append121(k, fd, rwf);
          r121 = (int64_t)off < 0
              ? ukx_inner(k, op == 4 ? 63 : 64, fd,
                          (uint32_t)addr, len, 0, 0, 0)
              : ukx_inner(k, op == 4 ? 67 : 68, fd,
                          (uint32_t)addr, len, (uint32_t)off, 0, 0);
          if (op == 5 && fd >= 0 && fd < (int32_t)UK_NFD &&
              k->fds[fd].used)
              k->fds[fd].flags = saved121; /* phase121 恢复 */
          return r121; } }
    case 1: { /* READV: len=iovcnt, phase121 rwf 面 */
        /* syscall_fail phase122: NOWAIT 判有效总长 */
        int32_t e121 = ukx_rwf_check121(k, fd,
            ukx_iov_total122(k, addr, len), rwf, 0);
        if (e121) return e121;
        return ukx_inner(k, 69, fd, (uint32_t)addr, len,
                         (uint32_t)off, 0, 0); }
    case 2: { /* WRITEV, syscall_fail phase121 rwf 面 */
        int32_t e121 = ukx_rwf_check121(k, fd,
            ukx_iov_total122(k, addr, len), rwf, 1), r121;
        uint32_t saved121;
        if (e121) return e121;
        if (fd < 0 || fd >= (int32_t)UK_NFD || !k->fds[fd].used)
            return ukx_inner(k, 70, fd, (uint32_t)addr, len,
                             (uint32_t)off, 0, 0);
        saved121 = ukx_rwf_append121(k, fd, rwf);
        r121 = ukx_inner(k, 70, fd, (uint32_t)addr, len,
                         (uint32_t)off, 0, 0);
        k->fds[fd].flags = saved121; /* phase121 恢复 */
        return r121; }
    case 3: /* FSYNC (rwf bit0=datasync) */
        return ukx_inner(k, (rwf & 1) ? 83 : 82, fd, 0, 0, 0, 0, 0);
    /* syscall_fail phase80: SYNC_FILE_RANGE(8)/FADVISE(24)/
     * MADVISE(25)/SEND(26)/RECV(27) 落地 (旧面落 default
     * 恒 -EINVAL, probe 亦未宣称)。布局据宿主 io_uring.h:
     * sync_range_flags/fadvise_advice/msg_flags 皆 rwf@28
     * union; MADVISE fd=-1, advice 同 fadvise_advice 面。
     * 经内层 syscall 真面 (sync_file_range 84/fadvise64
     * 223/madvise 233/sendto 206/recvfrom 207, 地址面
     * SEND/RECV 无目标地址同 connected send/recv),
     * 坏 flags/advice/fd 由内层响亮回。只放行不变。 */
    case 8: /* SYNC_FILE_RANGE: off/len/rwf=flags */
        return ukx_inner(k, 84, fd, (uint32_t)off, len, rwf, 0, 0);
    case 24: /* FADVISE: off/len/rwf=advice */
        return ukx_inner(k, 223, fd, (uint32_t)off, len, rwf, 0, 0);
    case 25: /* MADVISE: addr/len/rwf=advice, fd 忽略 */
        return ukx_inner(k, 233, (uint32_t)addr, len, rwf, 0, 0, 0);
    case 26: case 27: { /* SEND/RECV: addr/len/rwf=msg_flags;
        * syscall_fail phase83: ioprio RECVSEND 标志面 —
        * POLL_FIRST(1) 同步面无别, FIXED_BUF(4) 经
        * ukx_fixed83 校验注册 buffer 区间; REPORT_USAGE(8)
        * /其余位未建响亮 -EINVAL (旧面 ioprio 全忽略静默
        * 照跑)。syscall_fail phase84: RECV_MULTISHOT(2)
        * 由 enter 面 drain/武装 (exec 直达即 -EINVAL 守卫),
        * BUFFER_SELECT 单发 RECV 从 pbuf 组取缓冲 (addr
        * 忽略, len 非零为上限), 成功消费缓冲 CQE flags
        * 经 last_cqe_flags84 侧信道回 F_BUFFER|bid<<16,
        * 无缓冲/组不存在 -ENOBUFS, MULTISHOT 与 FIXED_BUF
        * 互斥。只放行不变。 */
        uint16_t iop83; int32_t r83;
        memcpy(&iop83, sqe + 2, 2);
        if (op == 26) {
            if (iop83 & ~(uint16_t)(1u | 4u)) return -UK_EINVAL;
        } else if (iop83 & ~(uint16_t)(1u | 2u | 4u))
            return -UK_EINVAL;
        if (iop83 & 2u) return -UK_EINVAL; /* phase84 enter 面 */
        if ((sflags & 32u) && (iop83 & 4u)) return -UK_EINVAL;
        if (sflags & 32u) { /* phase84 BUFFER_SELECT 单发 */
            uint16_t bgid84, bid84; uint64_t baddr84;
            uint32_t blen84, rlen84; int gi84;
            memcpy(&bgid84, sqe + 40, 2);
            r83 = ukx_pbuf84_peek(k, idx, bgid84, &baddr84,
                                  &blen84, &bid84, &gi84);
            if (r83) return r83;
            rlen84 = len && len < blen84 ? len : blen84;
            r83 = ukx_inner(k, 207, (uint32_t)fd,
                            (uint32_t)baddr84, rlen84, rwf, 0, 0);
            if (r83 >= 0) {
                ukx_pbuf95_consume(k, idx, gi84); /* phase95 */
                s->uring[idx].last_cqe_flags84 =
                    1u | ((uint32_t)bid84 << 16);
            }
            return r83;
        }
        if (iop83 & 4u) {
            r83 = ukx_fixed83(k, idx, sqe, addr, len, 0);
            if (r83) return r83;
        }
        return ukx_inner(k, op == 26 ? 206 : 207, fd,
                         (uint32_t)addr, len, rwf, 0, 0); }
    /* syscall_fail phase81: SENDMSG(9)/RECVMSG(10) 落地
     * (旧面落 default 恒 -EINVAL, probe 亦未宣称)。
     * 布局据宿主 io_uring.h: addr=msghdr*, rwf=msg_flags
     * union, len 未用。经内层 sendmsg 211/recvmsg 212
     * 真面 (msghdr 解析/iov/SCM_RIGHTS/地址面同 syscall
     * 口径), 坏 fd/msghdr 由内层响亮回。只放行不变。 */
    case 9: case 10: { /* SENDMSG/RECVMSG: addr=msghdr,
        * rwf=msg_flags; syscall_fail phase83: ioprio 同
        * SEND/RECV 口径 (POLL_FIRST 无别, FIXED_BUF 逐
        * iovec 段校验注册 buffer, 其余位 -EINVAL)。 */
        uint16_t iop83; int32_t r83;
        memcpy(&iop83, sqe + 2, 2);
        if (iop83 & ~(uint16_t)(1u | 4u)) return -UK_EINVAL;
        if (iop83 & 4u) {
            r83 = ukx_fixed83(k, idx, sqe, addr, len, 1);
            if (r83) return r83;
        }
        return ukx_inner(k, op == 9 ? 211 : 212, fd,
                         (uint32_t)addr, rwf, 0, 0, 0); }
    /* syscall_fail phase82: SEND_ZC(47)/SENDMSG_ZC(48) 落地
     * (旧面落 default 恒 -EINVAL, probe 亦未宣称)。布局同
     * SEND/SENDMSG (addr/len 或 msghdr, rwf=msg_flags);
     * ioprio@2 为 RECVSEND 标志面: POLL_FIRST(1) 同步面
     * 无别, REPORT_USAGE(8) 由投递面回报 (本面经内层
     * sendto/sendmsg 拷贝路径, 如实报 COPIED 不冒充真
     * 零拷贝); 其余位未建响亮 -EINVAL。syscall_fail
     * phase83: FIXED_BUF(4) 落地 (47 数据面/48 逐 iovec
     * 段校验注册 buffer, 同 ukx_fixed83)。
     * 双 CQE (结果 F_MORE + 通知 F_NOTIF) 在投递面。
     * 只放行不变。 */
    case 47: case 48: { /* SEND_ZC/SENDMSG_ZC */
        uint16_t iop82; int32_t r83;
        memcpy(&iop82, sqe + 2, 2);
        if (iop82 & ~(uint16_t)(1u | 4u | 8u)) return -UK_EINVAL;
        if (iop82 & 4u) {
            r83 = ukx_fixed83(k, idx, sqe, addr, len, op == 48);
            if (r83) return r83;
        }
        if (op == 47)
            return ukx_inner(k, 206, fd, (uint32_t)addr, len,
                             rwf, 0, 0);
        return ukx_inner(k, 211, fd, (uint32_t)addr, rwf,
                         0, 0, 0); }
    case 6: { /* POLL_ADD: syscall_fail phase87 武装面在
               * enter 提交/服务处; exec 直达 (链内等)
               * 同步就绪判定, events=len@24 poll32
               * (0 时 rwf 兼容面), ERR/HUP 恒报。 */
        uint16_t rev = 0; uint32_t ev87 = len ? len : rwf;
        if (fd < 0 || fd >= (int32_t)UK_NFD || !k->fds[fd].used)
            return -UK_EBADF;
        rev = uk_poll_rev(k, &k->fds[fd], NULL);
        return (int32_t)(rev & (uint16_t)(ev87 | 0x18u)); }
    case 7: return -UK_EINVAL; /* phase87 enter 面 */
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
    case 18: { /* OPENAT: fd=dirfd addr=path len=mode rwf=flags */
        /* syscall_fail phase72: direct descriptor —
         * file_index@44 非零时打开结果入注册文件表槽
         * (显式 file_index-1, ~0U INDEX_ALLOC 取首空
         * 槽满 -ENFILE, res=槽号; 显式 res=0)。文件
         * 赋值在前置 link 完成 后同批发生
         * (LINKED_FILE 面)。只放行不变。
         * syscall_fail phase109: 显式槽已占替换装入
         * (内核 io_install_fixed_file 先校验新文件/
         * 分配节点再 reset 槽, 旧文件引用释放; 旧面
         * 须空否则 -EBADF 为 phase72 模型口径退役)。
         * 打开失败不换旧文件, 越界仍 -EBADF。槽旧
         * fd 条目不关 (同 FILES_UPDATE 替换口径,
         * 注册引用与 guest fd 共条目模型登记)。 */
        uint32_t fidx72; int32_t r72; int slot72;
        memcpy(&fidx72, sqe + 44, 4);
        if (!fidx72)
            return ukx_inner(k, 56, fd, (uint32_t)addr, rwf,
                             len, 0, 0);
        if (fidx72 == 0xffffffffu) {
            slot72 = -1;
            for (r72 = 0; r72 < s->uring[idx].nfiles; r72++)
                if (s->uring[idx].files[r72] < 0) {
                    slot72 = (int)r72; break;
                }
            if (slot72 < 0) return -UK_ENFILE;
        } else {
            slot72 = (int)fidx72 - 1;
            if (slot72 >= s->uring[idx].nfiles)
                return -UK_EBADF; /* phase109 已占替换 */
        }
        r72 = ukx_inner(k, 56, fd, (uint32_t)addr, rwf, len,
                        0, 0);
        if (r72 < 0) return r72;
        /* CVE phase99: 槽赋值单源 (副本+旧副本释放) */
        ukx_reg_slot_set99(k, idx, slot72, r72,
            ukx_fd_stamp_gen_cve86(k, r72), NULL);
        return fidx72 == 0xffffffffu ? slot72 : 0; }
    case 19: { /* CLOSE: phase72 direct 槽关闭清槽 */
        int32_t r72 = ukx_inner(k, 57, fd, 0, 0, 0, 0, 0);
        if (r72 == 0 && fixed_slot72 >= 0)
            ukx_reg_slot_clear99(k, idx, fixed_slot72);
            /* CVE phase99 */
        return r72; }
    case 21: /* STATX: addr=path len=flags rwf=mask off=buf */
        return ukx_inner(k, 291, fd, (uint32_t)addr, len, rwf,
                         (uint32_t)off, 0);
    case 30: { /* SPLICE: fd=out, splice_fd_in@44=in (phase76);
              * syscall_fail phase77: 偏移值面 — splice_off_in
              * 在 addr@16, splice_off_out 在 off@8 (宿主
              * io_uring.h union 核对), -1=当前位, 其余负值
              * EINVAL; pipe 侧显式偏移 ESPIPE; 非 pipe 显式
              * 偏移经 lseek 定位后 splice 且恢复原文件位
              * (显式偏移不改文件位, 同 pread 口径), 不可
              * seek 面 lseek 错误原样回。只放行不变。 */
        uint32_t in_fd; int64_t oin = (int64_t)addr;
        int64_t oout = (int64_t)off; int32_t r77;
        int32_t save_in = -1, save_out = -1;
        memcpy(&in_fd, sqe + 44, 4);
        if (oin < -1 || oout < -1) return -UK_EINVAL;
        if (in_fd >= UK_NFD || !k->fds[in_fd].used ||
            fd < 0 || fd >= (int32_t)UK_NFD || !k->fds[fd].used)
            return -UK_EBADF;
        if (oin >= 0 && k->fds[in_fd].kind == UK_FD_PIPE)
            return -UK_ESPIPE; /* phase77 */
        if (oout >= 0 && k->fds[fd].kind == UK_FD_PIPE)
            return -UK_ESPIPE; /* phase77 */
        { /* intercept phase117: SPLICE ACCESS_PERM */
          int32_t pr117;
          if (uk_fan_perm_uring117(k, op, fd, off, addr,
                                   len, rwf, sqe, &pr117))
              return pr117; }
        if (oin >= 0) {
            save_in = ukx_inner(k, 62, in_fd, 0, 1, 0, 0, 0);
            if (save_in < 0) return save_in;
            r77 = ukx_inner(k, 62, in_fd, (uint32_t)oin, 0, 0, 0, 0);
            if (r77 < 0) return r77;
        }
        if (oout >= 0) {
            save_out = ukx_inner(k, 62, (uint32_t)fd, 0, 1, 0, 0, 0);
            if (save_out < 0) {
                if (oin >= 0)
                    (void)ukx_inner(k, 62, in_fd, (uint32_t)save_in,
                                    0, 0, 0, 0);
                return save_out;
            }
            r77 = ukx_inner(k, 62, (uint32_t)fd, (uint32_t)oout,
                            0, 0, 0, 0);
            if (r77 < 0) {
                if (oin >= 0)
                    (void)ukx_inner(k, 62, in_fd, (uint32_t)save_in,
                                    0, 0, 0, 0);
                return r77;
            }
        }
        r77 = ukx_inner(k, 76, in_fd, 0, (uint32_t)fd, 0, len, rwf);
        { /* syscall_fail phase89: 恢复定位的内层 lseek
           * 会清 block_req, 阻塞 splice 的 waiter 登记
           * (kind/options/偏移快照) 须跨恢复保存还原,
           * 否则显式偏移阻塞面误投 -EAGAIN 终局且
           * waiter 丢失 (phase77 登记交互)。 */
          uk_block_req blk89 = k->block_req;
          if (oin >= 0) /* phase77: 恢复原文件位 */
              (void)ukx_inner(k, 62, in_fd, (uint32_t)save_in,
                              0, 0, 0, 0);
          if (oout >= 0)
              (void)ukx_inner(k, 62, (uint32_t)fd,
                              (uint32_t)save_out, 0, 0, 0, 0);
          k->block_req = blk89; }
        return r77; }
    case 33: /* TEE: fd=in, splice_fd_in@44=out (phase76) */
        { uint32_t out_fd; memcpy(&out_fd, sqe + 44, 4);
          /* intercept phase138: TEE ACCESS_PERM 前置,
           * 未裁决 -EAGAIN+kind15 由提交面 splice89
           * 武装服务重执消费 verdict (同 SPLICE)。 */
          int32_t pr138;
          if (uk_fan_perm_uring117(k, op, fd, off, addr,
                                   len, rwf, sqe, &pr138))
              return pr138;
          return ukx_inner(k, 77, fd, out_fd, len, rwf, 0, 0); }
    case 34: /* SHUTDOWN: len=how */
        return ukx_inner(k, 210, fd, len, 0, 0, 0, 0);
    case 35: /* RENAMEAT: fd=olddir addr=old off=newdir? 近似:
              * addr2=newpath 在 off, rwf=flags,
              * newdir=splice_fd_in@44 (phase76) */
        { uint32_t ndir; memcpy(&ndir, sqe + 44, 4);
          return ukx_inner(k, 276, fd, (uint32_t)addr, ndir,
                           (uint32_t)off, rwf, 0); }
    case 36: /* UNLINKAT: fd=dirfd addr=path rwf=flags */
        return ukx_inner(k, 35, fd, (uint32_t)addr, rwf, 0, 0, 0);
    case 37: /* MKDIRAT: len=mode */
        return ukx_inner(k, 34, fd, (uint32_t)addr, len, 0, 0, 0);
    case 38: /* SYMLINKAT: syscall_fail phase77 真布局 —
              * fd=newdirfd, addr=target, addr2(off@8)=linkpath
              * (旧面误判形态不合恒 EINVAL); 经 symlinkat
              * syscall 面真建链接, EEXIST/写读删同源。 */
        return ukx_inner(k, 36, (uint32_t)addr, (uint32_t)fd,
                         (uint32_t)off, 0, 0, 0);
    case 39: /* LINKAT: fd=olddir addr=old off=newpath rwf=flags
              * newdir=splice_fd_in@44 (phase76) */
        { uint32_t ndir; memcpy(&ndir, sqe + 44, 4);
          return ukx_inner(k, 37, fd, (uint32_t)addr, ndir,
                           (uint32_t)off, rwf, 0); }
    case 40: { /* intercept phase106: MSG_RING 本体
              * (phase105 候选 1; 布局宿主 io_uring.h
              * 核对: addr=命令类型 0 MSG_DATA/
              * 1 MSG_SEND_FD, MSG_DATA off=user_data
              * len=res, msg_ring_flags@28 CQE_SKIP(1)
              * MSG_DATA 不适用响亮 EINVAL/FLAGS_PASS(2)
              * file_index@44 作目标 CQE flags; ioprio/
              * buf_index 非零 EINVAL 同真内核 prep 面。
              * intercept phase107: SEND_FD 真面 —
              * addr3@48=源环注册槽, file_index=目标
              * 槽+1 或 ~0U INDEX_ALLOC, off=目标 CQE
              * user_data, CQE_SKIP 适用 (只装不投),
              * FLAGS_PASS 与 file_index 同字段冲突
              * EINVAL; 显式目标 CQE res=0/alloc res=
              * 槽号, 同环 EINVAL, 源槽坏/空 EBADF,
              * 目标表空 ENXIO, 显式越界 EINVAL,
              * alloc 满 ENFILE, 显式占槽替换 (真内核
              * install 口径), 装 io_uring fd EBADF。
              * MSG_DATA 补真校验: addr3 非零 EINVAL,
              * 无 FLAGS_PASS 时 file_index 非零
              * EINVAL。目标坏 fd/非环/disabled
              * EBADFD (intercept phase108), 未 mmap
              * 双环 EINVAL 同 register
              * 31 口径; 跨环经 ukx_cqe_post84 投递
              * (满入 NODROP 暂存) + eventfd 同步,
              * 自环存 msg106_pending 由 enter 同批
              * 投递防同槽覆写。本条 CQE res 0。
              * 只放行不变。 */
        uint16_t iop106, bi106; uint32_t fidx106, cfl106;
        uint64_t a3_107; /* intercept phase107 addr3 */
        int tidx106;
        memcpy(&iop106, sqe + 2, 2);
        memcpy(&bi106, sqe + 40, 2);
        memcpy(&fidx106, sqe + 44, 4);
        memcpy(&a3_107, sqe + 48, 8);
        if (iop106 || bi106) return -UK_EINVAL;
        if (rwf & ~3u) return -UK_EINVAL;
        if (addr > 1) return -UK_EINVAL;
        if (addr == 0) {
            if (rwf & 1u) return -UK_EINVAL; /* CQE_SKIP */
            /* intercept phase107: MSG_DATA 真校验 */
            if (a3_107) return -UK_EINVAL;
            if (!(rwf & 2u) && fidx106)
                return -UK_EINVAL;
        } else if (rwf & 2u) {
            /* intercept phase107: FLAGS_PASS 与
             * file_index 目标槽同字段冲突 */
            return -UK_EINVAL;
        }
        /* intercept phase108: 目标 fd 非 io_uring 或
         * 目标环 disabled (R_DISABLED 未 ENABLE_RINGS)
         * 回 -EBADFD (liburing man msg_ring/msg_ring_fd
         * ERRORS 面, 旧面非环回 EBADF/disabled 照投);
         * disabled 不装 fd 不投 CQE, 目标 tail 不动。
         * 未 mmap 双环维持 EINVAL。只放行不变。 */
        if (fd < 0 || fd >= (int32_t)UK_NFD ||
            !k->fds[fd].used ||
            k->fds[fd].kind != UK_FD_IOURING)
            return -77; /* -EBADFD phase108 */
        tidx106 = k->fds[fd].obj;
        if (tidx106 < 0 || tidx106 >= UK_NURING ||
            !s->uring[tidx106].used)
            return -77; /* -EBADFD phase108 */
        if (!s->uring[tidx106].enabled)
            return -77; /* -EBADFD phase108 */
        if (!s->uring[tidx106].cq_ring ||
            !s->uring[tidx106].sq_ring)
            return -UK_EINVAL;
        if (addr == 1) { /* intercept phase107 SEND_FD */
            int srcfd107, dst107, i107;
            int32_t tres107;
            if (tidx106 == idx) return -UK_EINVAL;
            if (a3_107 >= (uint64_t)s->uring[idx].nfiles)
                return -UK_EBADF;
            srcfd107 = ukx_fixed_fd_cve89(k, idx,
                                          (int32_t)a3_107);
            if (srcfd107 < 0 ||
                k->fds[srcfd107].kind == UK_FD_IOURING)
                return -UK_EBADF;
            if (!s->uring[tidx106].nfiles)
                return -UK_ENXIO;
            if (fidx106 == 0xffffffffu) {
                dst107 = -1;
                for (i107 = 0;
                     i107 < s->uring[tidx106].nfiles;
                     i107++)
                    if (s->uring[tidx106].files[i107] < 0) {
                        dst107 = i107; break;
                    }
                if (dst107 < 0) return -UK_ENFILE;
                tres107 = dst107;
            } else {
                if (!fidx106) return -UK_EINVAL;
                dst107 = (int)fidx106 - 1;
                if (dst107 >= s->uring[tidx106].nfiles)
                    return -UK_EINVAL;
                tres107 = 0;
            }
            /* 显式占槽替换, alloc 首空槽; tag 随新
             * 节点清零。源槽保留 (send 非 move)。 */
            /* CVE phase99: 副本随迁目标槽 */
            ukx_reg_slot_set99(k, tidx106, dst107, srcfd107,
                s->uring[idx].file_gens[a3_107],
                &s->uring[idx].file_copies99[a3_107]);
            s->uring[tidx106].file_tags[dst107] = 0;
            if (rwf & 1u) return 0; /* CQE_SKIP */
            { uint32_t ch107 = ukx_rd32(k,
                  s->uring[tidx106].cq_ring);
              uint32_t ct107 = ukx_rd32(k,
                  s->uring[tidx106].cq_ring + 4);
              uint32_t cm107 = ukx_rd32(k,
                  s->uring[tidx106].cq_ring + 8);
              if (ukx_cqe_post84(k, tidx106, ch107,
                      &ct107, cm107, off, tres107, 0))
                  return -UK_EFAULT;
              ukx_wr32(k, s->uring[tidx106].cq_ring + 4,
                       ct107);
              if (s->uring[tidx106].eventfd_obj >= 0 &&
                  s->uring[tidx106].eventfd_obj <
                      UK_NEVENTFD &&
                  k->eventfds[s->uring[tidx106]
                      .eventfd_obj].used) {
                  k->eventfds[s->uring[tidx106]
                      .eventfd_obj].counter++;
                  k->eventfds[s->uring[tidx106]
                      .eventfd_obj].gen++;
              } }
            return 0;
        }
        cfl106 = (rwf & 2u) ? fidx106 : 0;
        if (tidx106 == idx) {
            s->uring[idx].msg106_pending = 1;
            s->uring[idx].msg106_ud = off;
            s->uring[idx].msg106_res = (int32_t)len;
            s->uring[idx].msg106_flags = cfl106;
            return 0;
        }
        { uint32_t ch106 = ukx_rd32(k,
              s->uring[tidx106].cq_ring);
          uint32_t ct106 = ukx_rd32(k,
              s->uring[tidx106].cq_ring + 4);
          uint32_t cm106 = ukx_rd32(k,
              s->uring[tidx106].cq_ring + 8);
          if (ukx_cqe_post84(k, tidx106, ch106, &ct106,
                  cm106, off, (int32_t)len, cfl106))
              return -UK_EFAULT;
          ukx_wr32(k, s->uring[tidx106].cq_ring + 4, ct106);
          if (s->uring[tidx106].eventfd_obj >= 0 &&
              s->uring[tidx106].eventfd_obj < UK_NEVENTFD &&
              k->eventfds[s->uring[tidx106].eventfd_obj]
                  .used) {
              k->eventfds[s->uring[tidx106].eventfd_obj]
                  .counter++;
              k->eventfds[s->uring[tidx106].eventfd_obj]
                  .gen++;
          } }
        return 0; }
    /* syscall_fail phase93: ACCEPT(13)/CONNECT(16)/
     * SOCKET(45) 落地 (旧面落 default 恒 -EINVAL, probe
     * 亦未宣称, phase92 普查登记)。布局据宿主
     * io_uring.h/liburing prep 面: ACCEPT fd=监听 fd,
     * addr=sockaddr*, off(addr2)=addrlen*, rwf=
     * accept_flags; CONNECT fd/addr/len=addrlen;
     * SOCKET fd=domain, len=type, off=protocol。
     * ACCEPT/SOCKET file_index@44 direct descriptor 同
     * OPENAT 口径 (显式槽已占替换 phase109, ~0U
     * INDEX_ALLOC 首空槽满 -ENFILE, 显式 res=0/
     * alloc res=槽号)。ACCEPT ioprio MULTISHOT(1) 武装
     * 面未建响亮 -EINVAL 不冒充; SOCKET 的 fd 是
     * domain 非文件, FIXED_FILE 响亮 -EINVAL。阻塞面
     * (无待 accept/连接未完成) 同 READ phase92 同步序
     * 口径即时 -EAGAIN CQE 不武装, block_req 清理防
     * enter 外层重放残留 (phase89 登记)。经内层
     * accept4 242/connect 203/socket 198 真面, 坏
     * fd/flags/domain/type 由内层响亮回。只放行不变。 */
    case 13: case 45: { /* ACCEPT / SOCKET */
        uint16_t iop93; uint32_t fidx93; int32_t r93;
        int slot93; uk_block_req saved93;
        memcpy(&iop93, sqe + 2, 2);
        memcpy(&fidx93, sqe + 44, 4);
        /* phase102: ACCEPT ioprio MULTISHOT(1) 武装面
         * 落地 (提交/服务面见 wait99 表 phase102 段:
         * 每连接 CQE F_MORE 常驻, 取消/错误终局);
         * 其余 ioprio 位与 SOCKET multishot 仍响亮
         * -EINVAL 不冒充。只放行不变。 */
        if (iop93 && !(op == 13 && iop93 == 1))
            return -UK_EINVAL;
        /* syscall_fail phase108: ACCEPT prep 口径对齐
         * 内核 io_accept_prep — multishot direct 须
         * file_index=INDEX_ALLOC(~0U) 逐连接动态选槽,
         * 显式槽 multishot prep -EINVAL (旧面首连接
         * 占显式槽投 F_MORE、第二连接撞已占槽
         * -EBADF 终局解武装, 且首连接被消费);
         * direct descriptor (显式/alloc) 带
         * SOCK_CLOEXEC 同 prep -EINVAL (direct 槽无
         * fd cloexec 面)。均在 accept 消费连接/占槽
         * 前响亮拒不武装。单发显式槽已占替换装入
         * (phase109, 连接真消费后才换槽, 无连接
         * 武装期旧文件保留) 与非 direct CLOEXEC
         * 不变。只放行不变。 */
        if (op == 13 && fidx93 &&
            ((iop93 == 1 && fidx93 != 0xffffffffu) ||
             (rwf & 524288u)))
            return -UK_EINVAL;
        if (op == 45 && fixed_slot72 >= 0)
            return -UK_EINVAL; /* fd=domain 非文件 */
        if (!fidx93) {
            saved93 = k->block_req; k->block_req.kind = 0;
            r93 = op == 13
                ? ukx_inner(k, 242, fd, (uint32_t)addr,
                            (uint32_t)off, rwf, 0, 0)
                : ukx_inner(k, 198, fd, len, (uint32_t)off,
                            0, 0, 0);
            /* phase99: ACCEPT 阻塞面保留内层
             * block_req 供 enter 面武装判定,
             * 其余恢复外层防重放残留。 */
            /* phase102: multishot 非阻塞监听无待
             * 连接 -EAGAIN 无内层登记时合成 kind9
             * 武装信号 (同 CONNECT phase101 口径),
             * 真内核 multishot 不因监听非阻塞终局。 */
            if (op == 13 && iop93 == 1 &&
                r93 == -UK_EAGAIN && !k->block_req.kind) {
                k->block_req.kind = 9; k->block_req.obj = -1;
                k->block_req.timeout_ms = -1;
            }
            if (!(op == 13 && r93 == -UK_EAGAIN &&
                  k->block_req.kind))
                k->block_req = saved93;
            return r93;
        }
        if (fidx93 == 0xffffffffu) {
            slot93 = -1;
            for (r93 = 0; r93 < s->uring[idx].nfiles; r93++)
                if (s->uring[idx].files[r93] < 0) {
                    slot93 = (int)r93; break;
                }
            if (slot93 < 0) return -UK_ENFILE;
        } else {
            slot93 = (int)fidx93 - 1;
            if (slot93 >= s->uring[idx].nfiles)
                return -UK_EBADF; /* phase109 已占替换 */
        }
        saved93 = k->block_req; k->block_req.kind = 0;
        r93 = op == 13
            ? ukx_inner(k, 242, fd, (uint32_t)addr,
                        (uint32_t)off, rwf, 0, 0)
            : ukx_inner(k, 198, fd, len, (uint32_t)off,
                        0, 0, 0);
        if (op == 13 && iop93 == 1 &&
            r93 == -UK_EAGAIN && !k->block_req.kind) {
            k->block_req.kind = 9; k->block_req.obj = -1;
            k->block_req.timeout_ms = -1;
        } /* phase102 同上 direct descriptor 面 */
        if (!(op == 13 && r93 == -UK_EAGAIN &&
              k->block_req.kind))
            k->block_req = saved93; /* phase99 同上 */
        if (r93 < 0) return r93;
        /* CVE phase99: 槽赋值单源 (副本+旧副本释放) */
        ukx_reg_slot_set99(k, idx, slot93, r93,
            ukx_fd_stamp_gen_cve86(k, r93), NULL);
        return fidx93 == 0xffffffffu ? slot93 : 0; }
    case 16: { /* CONNECT: fd/addr/len=addrlen */
        uint16_t iop93; int32_t r93; uk_block_req saved93;
        memcpy(&iop93, sqe + 2, 2);
        if (iop93) return -UK_EINVAL;
        saved93 = k->block_req; k->block_req.kind = 0;
        r93 = ukx_inner(k, 203, fd, (uint32_t)addr, len,
                        0, 0, 0);
        /* phase100: CONNECT 阻塞面 (unix backlog 满/
         * hostfd EINPROGRESS 未完成, 内层登记
         * block_req kind9 回 -EAGAIN) 保留信号供
         * enter 面武装判定, 其余恢复外层防重放
         * 残留。非阻塞面 -EAGAIN/-EINPROGRESS 无
         * 登记仍即时终局 (模型口径登记)。 */
        /* phase101: 非阻塞 poll 武装面销 phase100
         * 登记 — 非阻塞未完成三形 (-EAGAIN unix
         * backlog 满 / -EINPROGRESS(115) hostfd
         * 首发 / -EALREADY(114) hostfd 已在途重执)
         * 无内层登记时合成 kind9 武装信号供提交/
         * 服务面判定, 同阻塞面入 conn100 表无 CQE,
         * enter 服务重执完成/保持/错误终局。真内核
         * io_uring CONNECT 不因 fd 非阻塞即时回
         * EAGAIN/EINPROGRESS, 异步完成投 CQE。
         * 只放行不变。 */
        if ((r93 == -UK_EAGAIN || r93 == -115 ||
             r93 == -114) && !k->block_req.kind) {
            k->block_req.kind = 9; k->block_req.obj = -1;
            k->block_req.timeout_ms = -1;
        }
        if (!((r93 == -UK_EAGAIN || r93 == -115 ||
               r93 == -114) && k->block_req.kind))
            k->block_req = saved93;
        return r93; }
    /* syscall_fail phase94: OPENAT2(28)/EPOLL_CTL(29)
     * 落地 (旧面落 default 恒 -EINVAL, probe 亦未宣称,
     * phase93 登记)。布局据宿主 io_uring.h/liburing
     * prep 面: OPENAT2 fd=dirfd, addr=path,
     * off(addr2)=open_how*, len=how size, file_index@44
     * direct descriptor 同 OPENAT 口径 (显式槽已占
     * 替换 phase109, ~0U INDEX_ALLOC 首空槽满
     * -ENFILE, 显式 res=0/alloc res=槽号); EPOLL_CTL
     * fd=epfd, addr=epoll_event*, len=op (ADD1/DEL2/
     * MOD3), off=目标 fd。ioprio 非零两面响亮
     * -EINVAL。经内层 openat2 437 (open_how 解析/
     * RESOLVE_* 约束同 syscall 面) 与 epoll_ctl 21
     * (ADD/MOD 读 event, DEL 忽略 event, EEXIST/
     * ENOENT/EPERM 同 syscall 面) 真面, 坏
     * how/size/op/fd 由内层响亮回。只放行不变。 */
    case 28: { /* OPENAT2 */
        uint16_t iop94; uint32_t fidx94; int32_t r94;
        int slot94;
        memcpy(&iop94, sqe + 2, 2);
        memcpy(&fidx94, sqe + 44, 4);
        if (iop94) return -UK_EINVAL;
        /* intercept phase123: 不再 walker 前 raw 预检
         * (RESOLVE 分叉), 置标走内层 437 delegate 钩子
         * 认最终路径; 坏 how/resolve 与 direct 槽校验
         * 先于 perm 事件同真内核序。 */
        if (!fidx94) {
            uk_fan_perm_uring_oa2_123++;
            r94 = ukx_inner(k, 437, fd, (uint32_t)addr,
                            (uint32_t)off, len, 0, 0);
            uk_fan_perm_uring_oa2_123--;
            return r94;
        }
        if (fidx94 == 0xffffffffu) {
            slot94 = -1;
            for (r94 = 0; r94 < s->uring[idx].nfiles; r94++)
                if (s->uring[idx].files[r94] < 0) {
                    slot94 = (int)r94; break;
                }
            if (slot94 < 0) return -UK_ENFILE;
        } else {
            slot94 = (int)fidx94 - 1;
            if (slot94 >= s->uring[idx].nfiles)
                return -UK_EBADF; /* phase109 已占替换 */
        }
        uk_fan_perm_uring_oa2_123++; /* intercept phase123 */
        r94 = ukx_inner(k, 437, fd, (uint32_t)addr,
                        (uint32_t)off, len, 0, 0);
        uk_fan_perm_uring_oa2_123--;
        if (r94 < 0) return r94;
        /* CVE phase99: 槽赋值单源 (副本+旧副本释放) */
        ukx_reg_slot_set99(k, idx, slot94, r94,
            ukx_fd_stamp_gen_cve86(k, r94), NULL);
        return fidx94 == 0xffffffffu ? slot94 : 0; }
    case 29: { /* EPOLL_CTL: fd=epfd len=op off=目标
                * addr=event* */
        uint16_t iop94;
        memcpy(&iop94, sqe + 2, 2);
        if (iop94) return -UK_EINVAL;
        return ukx_inner(k, 21, fd, len, (uint32_t)off,
                         (uint32_t)addr, 0, 0); }
    /* syscall_fail phase95: PROVIDE_BUFFERS(31)/
     * REMOVE_BUFFERS(32)/EPOLL_WAIT(59) 落地 (旧面落
     * default 恒 -EINVAL, probe 未宣称, phase94 登记)。
     * 布局据 liburing prep 面: PROVIDE fd=nbufs,
     * addr=首缓冲, len=单缓冲长, off=起始 bid,
     * buf_group@40=bgid, 缓冲序排 addr+i*len/bid+i;
     * REMOVE fd=nbufs, buf_group=bgid, res=实删数;
     * EPOLL_WAIT fd=epfd, addr=events, len=maxevents,
     * rwf=flags (现无定义位, 非零响亮), off 须 0。
     * 经典组 FIFO 入队, BUFFER_SELECT 单发/多发经
     * peek 回退同源消费 (F_BUFFER|bid<<16); 与 pbuf
     * ring 同 bgid 互斥 -EINVAL, 组/缓冲模型上界
     * 4 组 x 64/组超限 -E2BIG 不静默截断, bid 域
     * 溢出 -EINVAL, 缓冲区不可写 -EFAULT。REMOVE
     * 组不存在 -ENOENT。EPOLL_WAIT 经内层
     * epoll_pwait 22 timeout=0 真面 (就绪写 events
     * res=计数, 坏 epfd/maxevents 内层响亮); 未就绪
     * 同 ACCEPT phase93 同步序口径即时 -EAGAIN 不
     * 武装 (真内核异步武装面未建登记), block_req
     * 清理防重放残留。ioprio 非零三面 -EINVAL。
     * 只放行不变。 */
    case 31: { /* PROVIDE_BUFFERS */
        uint16_t iop95, bgid95; int ci95, i95;
        uint64_t total95;
        memcpy(&iop95, sqe + 2, 2);
        memcpy(&bgid95, sqe + 40, 2);
        if (iop95 || rwf) return -UK_EINVAL;
        if (fd <= 0 || !len) return -UK_EINVAL;
        if (off > 0xffffu || off + (uint64_t)fd > 0x10000u)
            return -UK_EINVAL; /* bid 16 位域 */
        total95 = (uint64_t)len * (uint32_t)fd;
        if (addr > UK_MEM || total95 > UK_MEM ||
            uk_mem_check(k, (uint32_t)addr, (uint32_t)total95, 2))
            return -UK_EFAULT;
        if (ukx_pbuf84_find(k, idx, bgid95) >= 0)
            return -UK_EINVAL; /* ring 组同 bgid 互斥 */
        ci95 = ukx_classic95_find(k, idx, bgid95);
        if (ci95 < 0) {
            for (i95 = 0; i95 < 4; i95++)
                if (!s->uring[idx].classic95[i95].used) {
                    ci95 = i95; break;
                }
            if (ci95 < 0) return -7; /* -E2BIG 组表满 */
            s->uring[idx].classic95[ci95].used = 1;
            s->uring[idx].classic95[ci95].bgid = bgid95;
            s->uring[idx].classic95[ci95].n = 0;
        }
        if (s->uring[idx].classic95[ci95].n + fd > 64)
            return -7; /* -E2BIG 模型上界不截断 */
        for (i95 = 0; i95 < fd; i95++) {
            int n95 = s->uring[idx].classic95[ci95].n++;
            s->uring[idx].classic95[ci95].bufs[n95].addr =
                (uint32_t)(addr + (uint64_t)i95 * len);
            s->uring[idx].classic95[ci95].bufs[n95].len = len;
            s->uring[idx].classic95[ci95].bufs[n95].bid =
                (uint16_t)(off + i95);
        }
        return 0; }
    case 32: { /* REMOVE_BUFFERS: res=实删数 */
        uint16_t iop95, bgid95; int ci95, rm95, i95;
        memcpy(&iop95, sqe + 2, 2);
        memcpy(&bgid95, sqe + 40, 2);
        if (iop95 || rwf) return -UK_EINVAL;
        if (fd <= 0) return -UK_EINVAL;
        ci95 = ukx_classic95_find(k, idx, bgid95);
        if (ci95 < 0) return -UK_ENOENT;
        rm95 = fd < s->uring[idx].classic95[ci95].n
             ? fd : s->uring[idx].classic95[ci95].n;
        for (i95 = rm95; i95 < s->uring[idx].classic95[ci95].n;
             i95++)
            s->uring[idx].classic95[ci95].bufs[i95 - rm95] =
                s->uring[idx].classic95[ci95].bufs[i95];
        s->uring[idx].classic95[ci95].n -= rm95;
        if (!s->uring[idx].classic95[ci95].n)
            s->uring[idx].classic95[ci95].used = 0;
        return rm95; }
    case 59: { /* EPOLL_WAIT: fd=epfd addr=events
                * len=maxevents rwf=flags */
        uint16_t iop95; int32_t r95; uk_block_req saved95;
        memcpy(&iop95, sqe + 2, 2);
        if (iop95 || rwf || off) return -UK_EINVAL;
        saved95 = k->block_req; k->block_req.kind = 0;
        r95 = ukx_inner(k, 22, fd, (uint32_t)addr, len, 0, 0, 0);
        k->block_req = saved95;
        if (r95 == 0) { /* phase99: 未就绪登记武装信号 */
            k->block_req.kind = 4; k->block_req.obj = -1;
            k->block_req.timeout_ms = -1;
            return -UK_EAGAIN;
        }
        return r95; }
    /* syscall_fail phase96: WAITID(50)/FUTEX_WAIT(51)
     * 落地 (旧面落 default 恒 -EINVAL, probe 未宣称,
     * phase95 登记)。布局据 liburing prep 面:
     * WAITID fd=id, addr=infop, len=idtype,
     * off=options, waitid_flags@28 (现无定义位,
     * 非零响亮); FUTEX_WAIT fd=0, addr=uaddr,
     * off=val, addr3@48=mask, futex_flags@28
     * (size 位 0-1/PRIVATE 0x80, NUMA 与其余位
     * 同 futex2 面响亮 -EINVAL), len/ioprio/
     * buf_index 非零响亮。WAITID 经内层 waitid 95
     * 真面 (WNOHANG/已退出 res0 写 infop, 无子
     * -ECHILD, 坏 idtype/options 内层响亮);
     * 子进程未退出内层登记 block_req 回 -EAGAIN,
     * enter 提交面据此武装无 CQE (同 splice89),
     * enter 服务重执完成投终局。FUTEX_WAIT 值
     * 不符即时 -EAGAIN 终局 (真内核口径), 值符
     * 登记 block_req 信号回 -EAGAIN 武装, 服务
     * 重执值变回 res0 终局 (wake 后 enter 同
     * 序可见; mask 位选择性/纯改值无 wake 亦
     * 完成为模型口径登记, 不入 fwait 表防同
     * tid 真等待者被误清)。只放行不变。 */
    case 50: { /* WAITID: fd=id addr=infop len=idtype
                * off=options rwf=waitid_flags */
        uint16_t iop96, bi96;
        memcpy(&iop96, sqe + 2, 2);
        memcpy(&bi96, sqe + 40, 2);
        if (iop96 || rwf || bi96) return -UK_EINVAL;
        if (off >> 32) return -UK_EINVAL;
        return ukx_inner(k, 95, len, (uint32_t)fd,
                         (uint32_t)addr, (uint32_t)off, 0, 0); }
    case 51: { /* FUTEX_WAIT: addr=uaddr off=val
                * addr3@48=mask rwf=futex_flags */
        uint16_t iop96, bi96; uint64_t mask96, cur96 = 0;
        uint32_t size96;
        memcpy(&iop96, sqe + 2, 2);
        memcpy(&bi96, sqe + 40, 2);
        memcpy(&mask96, sqe + 48, 8);
        if (iop96 || len || bi96 || fd) return -UK_EINVAL;
        /* syscall_fail phase126: SQE futex 同 futex2
         * 面仅 U32 size, val 超 32 位 -EINVAL
         * (宿主 futex_wait 实测; SQE mask 为 u64
         * 字段, -1 全掩码既有面保留不截断拒)。
         * 只放行不变。 */
        if ((rwf & ~0x83u) || (rwf & 3u) != 2u ||
            off > 0xffffffffull)
            return -UK_EINVAL;
        if (!mask96) return -UK_EINVAL;
        size96 = 1u << (rwf & 3u);
        if (addr & (size96 - 1)) return -UK_EINVAL;
        if (addr > UK_MEM - size96 ||
            uk_mem_check(k, (uint32_t)addr, size96, 1))
            return -UK_EFAULT;
        memcpy(&cur96, k->mem + addr, size96);
        /* syscall_fail phase97: 武装重执完成条件收口
         * 真内核口径 — 仅 wake 标记 (sqe[62], SQE
         * FUTEX_WAKE / futex wake syscall mask 匹配
         * 置位) 回 res0; 纯改值无 wake 保持武装
         * (phase96 值变即完成模型口径退役, phase96
         * 门禁 syscall wake 计数期望同步 0->1)。 */
        if (sqe[63] && sqe[62]) return 0;
        if (cur96 != (off & (size96 == 8 ? ~0ull
                                : ((1ull << (size96 * 8)) - 1)))) {
            if (sqe[63]) { /* 武装中值变无 wake: 保持 */
                k->block_req.kind = 4; k->block_req.obj = -1;
                k->block_req.timeout_ms = -1;
                return -UK_EAGAIN;
            }
            return -UK_EAGAIN; /* 初投不符终局 */
        }
        k->block_req.kind = 4; k->block_req.obj = -1;
        k->block_req.timeout_ms = -1;
        return -UK_EAGAIN; /* 值符: enter 面武装 */ }
    /* syscall_fail phase97: FUTEX_WAKE(52)/
     * FUTEX_WAITV(53) 落地 (phase96 登记候选)。
     * WAKE 布局 liburing prep: addr=uaddr,
     * off=nr_wake, addr3@48=mask, futex_flags@28
     * 同 WAIT 面校验; 先唤醒武装 SQE 等待者
     * (mask 交集, helper 单源), 余量经内层
     * futex_wake(454) 唤醒真 fwait 等待者
     * (suppress 防 hook 双计), res=合计唤醒数。
     * WAITV: addr=futex_waitv 数组 (24B/条:
     * val/uaddr/flags/reserved), len=nr (1..128
     * 同 FUTEX_WAITV_MAX), rwf/ioprio/buf_index/
     * fd/off 非零响亮; 逐条 flags/reserved/对齐/
     * 可读校验, 任一值不符初投 -EAGAIN 终局,
     * 全符武装入 wait96 表, wake 标记条目索引
     * 后服务重执 res=索引。只放行不变。 */
    case 52: { /* FUTEX_WAKE: addr=uaddr off=nr
                * addr3@48=mask rwf=futex_flags */
        uint16_t iop97, bi97; uint64_t mask97;
        uint32_t size97; int nr97, woken97;
        memcpy(&iop97, sqe + 2, 2);
        memcpy(&bi97, sqe + 40, 2);
        memcpy(&mask97, sqe + 48, 8);
        if (iop97 || len || bi97 || fd) return -UK_EINVAL;
        /* syscall_fail phase126: 同 SQE WAIT 面仅
         * U32 (mask u64 全掩码保留)。只放行不变。 */
        if ((rwf & ~0x83u) || (rwf & 3u) != 2u)
            return -UK_EINVAL;
        if (!mask97) return -UK_EINVAL;
        size97 = 1u << (rwf & 3u);
        if (addr & (size97 - 1)) return -UK_EINVAL;
        /* syscall_fail phase116: SQE FUTEX_WAKE 不
         * 解引用 uaddr (同 uk_futex phase116), 只查
         * 范围, PROT_NONE/munmap 后仍唤醒。 */
        /* syscall_fail phase124: SQE FUTEX_WAKE 非
         * private 同须可读 (同 uk_futex phase124,
         * 武装等待者不先唤醒)。只放行不变。 */
        if (addr > UK_MEM - size97 ||
            (!(rwf & 0x80u) &&
             uk_mem_check(k, (uint32_t)addr, size97, 1)))
            return -UK_EFAULT;
        nr97 = off > 0x7fffffffu ? 0x7fffffff : (int)off;
        /* syscall_fail phase154: SQE WAKE 同统一
         * 队列序 — mask 32 位内直调统一
         * 循环 (PI 先 -EINVAL 武装不唤, plain 先
         * 唤 plain); mask 高位 fwait bitset 不
         * 匹配无 PI 遭遇, 旧 armed 面不变。 */
        if (mask97 <= 0xffffffffull) {
            int32_t kf154; uint32_t ka154;
            uk_futex_key(k, (uint32_t)addr, !!(rwf & 0x80u),
                         &kf154, &ka154);
            return uk_futex_wake_unified154(k, NULL, addr,
                !!(rwf & 0x80u), kf154, ka154, nr97,
                (uint32_t)mask97); }
        woken97 = ukx_futex_wake_armed97(k, addr, nr97, mask97,
                                         !!(rwf & 0x80u)); /* phase148 */
        if (woken97 < nr97) {
            int32_t r97;
            ukx_futex_wake_suppress97 = 1;
            r97 = ukx_inner(k, 454, (uint32_t)addr,
                            (uint32_t)mask97,
                            (uint32_t)(nr97 - woken97), rwf, 0, 0);
            ukx_futex_wake_suppress97 = 0;
            if (r97 > 0) woken97 += r97;
        }
        return woken97; }
    case 53: { /* FUTEX_WAITV: addr=waitv 数组
                * len=nr rwf 须 0 */
        uint16_t iop97, bi97; uint32_t ei97;
        memcpy(&iop97, sqe + 2, 2);
        memcpy(&bi97, sqe + 40, 2);
        if (iop97 || bi97 || fd || off || rwf)
            return -UK_EINVAL;
        if (!len || len > 128) return -UK_EINVAL;
        if (addr > UK_MEM - len * 24u ||
            uk_mem_check(k, (uint32_t)addr, len * 24u, 1))
            return -UK_EFAULT;
        if (sqe[63] && sqe[62]) return sqe[62] - 1;
        for (ei97 = 0; ei97 < len; ei97++) {
            uint64_t val97, ea97, cur97 = 0;
            uint32_t fl97, res97, size97;
            memcpy(&val97, k->mem + addr + ei97 * 24, 8);
            memcpy(&ea97, k->mem + addr + ei97 * 24 + 8, 8);
            memcpy(&fl97, k->mem + addr + ei97 * 24 + 16, 4);
            memcpy(&res97, k->mem + addr + ei97 * 24 + 20, 4);
            /* syscall_fail phase126: 条目仅 U32/
             * val 32 位内 (同 waitv 面)。 */
            if (res97 || (fl97 & ~0x83u) ||
                (fl97 & 3u) != 2u || val97 > 0xffffffffull)
                return -UK_EINVAL;
            size97 = 1u << (fl97 & 3u);
            if (ea97 & (size97 - 1)) return -UK_EINVAL;
            if (ea97 > UK_MEM - size97 ||
                uk_mem_check(k, (uint32_t)ea97, size97, 1))
                return -UK_EFAULT;
            memcpy(&cur97, k->mem + ea97, size97);
            if (cur97 != (val97 & (size97 == 8 ? ~0ull
                              : ((1ull << (size97 * 8)) - 1)))) {
                if (sqe[63]) break; /* 武装中值变无 wake */
                return -UK_EAGAIN;
            }
        }
        k->block_req.kind = 4; k->block_req.obj = -1;
        k->block_req.timeout_ms = -1;
        return -UK_EAGAIN; /* 全符/武装保持: enter 武装 */ }
    /* syscall_fail phase103: URING_CMD(46) socket 命令面
     * 落地 (phase102 登记候选; 旧面落 default 恒
     * -EINVAL, probe 亦未宣称)。布局据宿主 io_uring.h:
     * cmd_op@8 (pad1@12), level@16/optname@20,
     * optlen@44, optval@48; ioprio/len/uring_cmd_flags
     * 非零响亮 -EINVAL (FIXED 注册缓冲命令面未建不
     * 冒充)。SOCKET_URING_OP: SIOCINQ(0)/SIOCOUTQ(1)
     * res=队列字节数 (监听态 -EINVAL, netlink 无
     * prot ioctl 面 -EOPNOTSUPP 登记), GETSOCKOPT(2)
     * 限 SOL_SOCKET (余 level -EOPNOTSUPP), res=更新后
     * optlen (经内层 getsockopt 209 + scratch optlen
     * 单元), SETSOCKOPT(3) 经内层 setsockopt 208
     * res=0/负 errno。非 socket fd -EOPNOTSUPP (无
     * uring_cmd 面), 未知 cmd_op (含 TX_TIMESTAMP/
     * GETSOCKNAME 新面未建) -EOPNOTSUPP 不冒充。
     * 只放行不变。 */
    case 46: { /* URING_CMD: socket 命令面 phase103 */
        uint16_t iop103; uint32_t cmd103, level103;
        uint32_t optname103, optlen103; uint64_t optval103;
        uk_sock *so103;
        memcpy(&iop103, sqe + 2, 2);
        cmd103 = (uint32_t)off;
        memcpy(&level103, sqe + 16, 4);
        memcpy(&optname103, sqe + 20, 4);
        memcpy(&optlen103, sqe + 44, 4);
        memcpy(&optval103, sqe + 48, 8);
        if (iop103 || (off >> 32) || len || rwf)
            return -UK_EINVAL;
        if (fd < 0 || fd >= UK_NFD || !k->fds[fd].used)
            return -UK_EBADF;
        so103 = uk_sock_of(k, &k->fds[fd]);
        if (!so103) return -UK_EOPNOTSUPP;
        switch (cmd103) {
        case 0: case 1: { /* SIOCINQ / SIOCOUTQ */
            uint32_t n103 = 0;
            if (so103->listening) return -UK_EINVAL;
            if (so103->family == UK_AF_NETLINK)
                return -UK_EOPNOTSUPP;
            if (cmd103 == 0) {
                n103 = so103->qbytes;
                if (so103->hostfd >= 0) {
                    int hn103 = 0;
                    if (ioctl(so103->hostfd, FIONREAD,
                              &hn103) == 0 && hn103 > 0)
                        n103 += (uint32_t)hn103;
                }
            } else {
                uk_sock *peer103 = uk_sock_peer(k, so103);
                if (peer103) n103 = peer103->qbytes;
                if (so103->hostfd >= 0) {
                    int hn103 = 0;
                    if (ioctl(so103->hostfd, 0x5411,
                              &hn103) == 0 && hn103 > 0)
                        n103 += (uint32_t)hn103;
                }
            }
            return (int32_t)n103; }
        case 2: { /* GETSOCKOPT: res=更新后 optlen */
            int32_t r103;
            if (level103 != 1) return -UK_EOPNOTSUPP;
            if ((int32_t)optlen103 < 0) return -UK_EINVAL;
            if (!s->scratch_addr) {
                r103 = ukx_inner(k, 222, 0, 8192, 3, 0x22,
                                 0xffffffffu, 0);
                if (r103 < 0) return r103;
                s->scratch_addr = (uint32_t)r103;
            }
            ukx_wr32(k, s->scratch_addr, optlen103);
            r103 = ukx_inner(k, 209, (uint32_t)fd, level103,
                             optname103, (uint32_t)optval103,
                             s->scratch_addr, 0);
            if (r103) return r103;
            return (int32_t)ukx_rd32(k, s->scratch_addr); }
        case 3: /* SETSOCKOPT */
            return ukx_inner(k, 208, (uint32_t)fd, level103,
                             optname103, (uint32_t)optval103,
                             optlen103, 0);
        default:
            return -UK_EOPNOTSUPP;
        } }
    /* syscall_fail phase104: FIXED_FD_INSTALL(54) 落地
     * (phase103 登记候选; 旧面落 default 恒 -EINVAL,
     * probe 亦未宣称)。布局据宿主 io_uring.h:
     * fd=固定文件槽号 (须带 IOSQE_FIXED_FILE, 通用
     * 解析已把空槽/越界回 -EBADF; 无 FIXED_FILE 标
     * 同真内核 -EBADF), install_fd_flags@28 仅
     * NO_CLOEXEC(1) (缺省新 fd 带 O_CLOEXEC), 其余
     * 位 -EINVAL; ioprio/off/addr/len/file_index@44
     * 非零响亮 -EINVAL (模型收紧, liburing prep 恒
     * 零)。经内层 fcntl(25) F_DUPFD_CLOEXEC(1030)/
     * F_DUPFD(0) 真 dup: 新 fd 与槽文件共享 open
     * file description (偏移共享), res=新 fd, 槽
     * 本身不消费可重复 install。只放行不变。 */
    case 54: { /* FIXED_FD_INSTALL: 槽文件装入 fd 表 */
        uint16_t iop104; uint32_t fidx104;
        memcpy(&iop104, sqe + 2, 2);
        memcpy(&fidx104, sqe + 44, 4);
        if (fixed_slot72 < 0) return -UK_EBADF;
        if (iop104 || off || addr || len || fidx104 ||
            (rwf & ~1u))
            return -UK_EINVAL;
        return ukx_inner(k, 25, (uint32_t)fd,
                         (rwf & 1u) ? 0u : 1030u, 0, 0, 0, 0); }
    default:
        return -UK_EINVAL;
    }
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
    /* intercept phase66: register 27..30 新 opcode 逐面
     * 命名 (27 NAPI/28 UNREGISTER_NAPI 网络忙轮询登记,
     * 29 CLOCK 环定时钟, 30 CLONE_BUFFERS 跨环克隆
     * 登记缓冲; 实现面 intercept phase104 落地,
     * 尝试即记录同 phase23,
     * 31+ 未定版仍 unknown 登记) */
    case 27: case 28: point = "io_uring_reg_napi"; break;
    case 29: point = "io_uring_reg_clock"; break;
    case 30: point = "io_uring_reg_clone_buffers"; break;
    /* intercept phase109: register 编号上游 UAPI
     * 核实纠正 (31 SEND_MSG_RING/32 ZCRX_IFQ/
     * 33 RESIZE_RINGS/34 MEM_REGION/35 QUERY/
     * 36 ZCRX_CTRL/37 BPF_FILTER; phase105 误定
     * 32/33 错位一位, 真 guest 误派发)。逐面命名,
     * QUERY 只读面。只放行不变。 */
    case 31: point = "io_uring_reg_send_msg_ring"; break;
    case 32: point = "io_uring_reg_zcrx_ifq"; break;
    case 33: point = "io_uring_reg_resize_rings"; break;
    case 34: point = "io_uring_reg_mem_region"; break;
    case 35: point = "io_uring_reg_query"; break;
    case 36: point = "io_uring_reg_zcrx_ctrl"; break;
    case 37: point = "io_uring_reg_bpf_filter"; break;
    default: point = "io_uring_reg_unknown"; break;
    }
    (void)uk_hook_named_path(k, k->curctx, NULL, "file",
                             (opcode == 8 || opcode == 26 || opcode == 35) ? ro : rw,
                             (opcode == 8 || opcode == 26 ||
                              opcode == 35) ? 1 : 2,
                             point);
}
/* intercept phase109: REGISTER_QUERY(35) 链面。
 * arg=io_uring_query_hdr 链 (40B: next_entry/
 * query_data/query_op/size/result/resv[3]),
 * nr_args 须 0, fd=-1 无环可调 (man), 环面同。
 * query 数据结构布局本树未核实, 不编造能力值:
 * 逐条 result=-ENOTSUP 响亮登记, 链上限 1000
 * (上游 IO_MAX_QUERY_ENTRIES 口径) 防自环死循,
 * 坏链指针 EFAULT。只放行不变。 */
static int ukx_query109(uk_kernel *k, uint32_t arg,
                        uint32_t nr) {
    uint32_t cur = arg; int i;
    if (nr) return -UK_EINVAL;
    for (i = 0; i < 1000; i++) {
        uint8_t h[40]; uint64_t nxt, qdata;
        uint32_t qop, qsize, qres; int ret110;
        if (ukx_gread(k, cur, h, 40)) return -UK_EFAULT;
        memcpy(&nxt, h, 8);
        memcpy(&qdata, h + 8, 8);
        memcpy(&qop, h + 16, 4);
        memcpy(&qsize, h + 20, 4);
        memcpy(&qres, h + 24, 4);
        /* intercept phase110: 上游 io_handle_query_entry
         * 头面语义 (公开 UAPI/手册核实, clean-room):
         * query_op>=3 (OPCODES/ZCRX/SCQ 之外)
         * result=-EOPNOTSUPP; resv 非零/result 非零/
         * size=0 result=-EINVAL; 已知 op 数据布局
         * 本树仍未核实, result=-ENOTSUP 响亮登记
         * 不编造能力值。回写 size=min(usize,
         * res_size=0)=0; copy_struct_to_user 口径
         * query_data 前 usize 字节清零, 坏指针
         * EFAULT 且 hdr 不回写。只放行不变。 */
        if (qop >= 3) ret110 = -95; /* EOPNOTSUPP */
        else if (qres || !qsize ||
                 ukx_rd32(k, cur + 28) ||
                 ukx_rd32(k, cur + 32) ||
                 ukx_rd32(k, cur + 36))
            ret110 = -UK_EINVAL;
        else ret110 = -UK_ENOTSUP;
        /* intercept phase111: 大 size 面。phase110
         * size>8192 一律整调用 EFAULT 为本树自造上限:
         * copy_struct_to_user 口径前 usize 字节清零,
         * 合法大缓冲应成功。现整区先校验 (越界/回绕
         * EFAULT 且 hdr/data 不半改) 后分块清零全
         * usize。只放行不变。 */
        if (qsize) {
            uint8_t z110[256]; uint32_t done110 = 0;
            if (qdata >> 32) return -UK_EFAULT;
            if (uk_mem_check(k, (uint32_t)qdata, qsize, 2))
                return -UK_EFAULT;
            memset(z110, 0, sizeof(z110));
            while (done110 < qsize) {
                uint32_t chunk110 = qsize - done110;
                if (chunk110 > sizeof(z110))
                    chunk110 = sizeof(z110);
                if (ukx_gwrite(k, (uint32_t)qdata +
                        done110, z110, chunk110))
                    return -UK_EFAULT;
                done110 += chunk110;
            }
        }
        uk_put32(h, 20, 0);
        uk_put32(h, 24, (uint32_t)ret110);
        if (ukx_gwrite(k, cur + 20, h + 20, 8))
            return -UK_EFAULT;
        if (!nxt) return 0;
        if (nxt >> 32) return -UK_EFAULT;
        cur = (uint32_t)nxt;
    }
    return -UK_EINVAL;
}
/* syscall_fail phase56: 当前任务 tid (主线程退化 pid,
 * 同 rseq 口径) 与注册环 offset 查询。 */
static uint32_t ukx_ringfd_tid(uk_kernel *k) {
    return (uk_tls_pid == k->cur_pid && uk_tls_tid)
               ? uk_tls_tid : k->cur_pid;
}
static int ukx_ringfd_lookup(uk_kernel *k, uint32_t off) {
    uk_extra_state *s = uk_extra(k); int i;
    uint32_t tid = ukx_ringfd_tid(k);
    for (i = 0; i < 256; i++)
        if (s->ringfds[i].used && s->ringfds[i].pid == k->cur_pid &&
            s->ringfds[i].tid == tid && s->ringfds[i].off == off)
            return s->ringfds[i].idx;
    return -1;
}
/* syscall_fail phase58: 注册环 fd 退出回收 (phase57 登记
 * 缺口)。登记按任务持有 uring ref, 旧面线程 exit/进程
 * exit_group/信号死均不回收: 槽残留 (pid/tid 复用误认
 * 他任务登记) 且 ref 泄漏占 uring 槽 (16 表逐个耗尽)。
 * 现线程退出清本 tid 槽 (tid 全局唯一, 同 rseq/seccomp
 * 口径), 进程退出清本 pid 全部槽, 逐槽释放 ref, 归零
 * 释放环; 他任务登记不动。幂等 (exit 分发与线程事件
 * 双调不重复释放)。只放行不变。 */
static void ukx_ringfd_reclaim(uk_kernel *k, uint32_t pid,
                               uint32_t tid) {
    uk_extra_state *s = uk_extra(k); int i;
    for (i = 0; i < 256; i++) {
        if (!s->ringfds[i].used) continue;
        if (pid && s->ringfds[i].pid != pid) continue;
        if (tid && s->ringfds[i].tid != tid) continue;
        if (s->ringfds[i].idx >= 0 &&
            s->ringfds[i].idx < UK_NURING &&
            --s->uring[s->ringfds[i].idx].ref <= 0) {
            ukx_reg_clear_all99(k, s->ringfds[i].idx);
            ukx_armed_clear_all100(k, s->ringfds[i].idx);
            s->uring[s->ringfds[i].idx].used = 0;
        } /* CVE phase99 */
        s->ringfds[i].used = 0;
    }
}
/* syscall_fail phase78: SUBMIT_STABLE 引用数据批快照
 * (phase75 登记缺口)。phase75 只快照 SQE 本体, 同批
 * 前序 IO (如 READ) 覆写后序 SQE 引用的 WRITE 数据/
 * WRITEV iovec 数组+段/READV iovec 数组/路径串/
 * TIMEOUT timespec 时, 后序现读被污染。现 enter 批
 * 快照时同拷引用数据 (每 SQE <=20 区/<=1MiB, 路径
 * <=4096 含 NUL, iovcnt<=256; 超界/不可读区不快照,
 * 执行面原样报错), 执行该条前把快照换入 guest 内存、
 * 执行后恢复换入前的现值 (引用区皆输入面, guest 可见
 * 状态仍为前序覆写值)。只放行不变。 */
/* syscall_fail phase79: 快照上界扩面 — 区表动态扩容
 * (旧定长 20 区: WRITEV 20+ 段尾段不快照), 总字节
 * 1MiB -> 16MiB (旧面 >1MiB WRITE 全不快照), iovcnt
 * 256 -> 1024 同 UIO_MAXIOV。超界/不可读仍不快照。 */
/* syscall_fail phase86: 快照批总上界 (phase77/79 登记
 * 缺口) — 旧面只有单 SQE 16MiB 上界, 整批无总界:
 * setup entries 上限 4096, 一批可逼宿主 malloc
 * 4096x16MiB 快照 (swap_in 再一份 cur), guest 可
 * 撑爆宿主内存。现整批快照总字节 <=32MiB、总区数
 * <=8192 (区数界防 WRITEV/SENDMSG 千段小区分批
 * malloc 洪泛), 预算按 SQE 序逐区消费, 超预算区
 * 不快照 (同单 SQE 超界降级口径: 执行面现读,
 * 前序覆写可见), 预算每 enter 批重置不跨批累计。
 * 只放行不变。 */
#define UKX_REF78_MAXBYTES (16u << 20)
#define UKX_REF86_BATCH_MAXBYTES (32u << 20) /* phase86 */
#define UKX_REF86_BATCH_MAXREGIONS 8192 /* phase86 */
typedef struct {
    uint32_t addr, len;
    uint8_t *snap, *cur;
} ukx_ref78;
typedef struct {
    ukx_ref78 *r; /* phase79 动态 */
    int n, cap;
    uint32_t total;
    uint32_t limit; /* phase86: 本 SQE 字节预算 */
    int limit_regions; /* phase86: 本 SQE 区数预算 */
} ukx_refs78;
static void ukx_ref78_add(uk_kernel *k, ukx_refs78 *rs,
                          uint64_t addr, uint64_t len) {
    ukx_ref78 *r;
    if (!len || (addr >> 32) || len > UKX_REF78_MAXBYTES ||
        rs->total + len > rs->limit ||
        rs->n >= rs->limit_regions) /* phase86 */
        return;
    if (uk_mem_check(k, (uint32_t)addr, (uint32_t)len, 1))
        return;
    if (rs->n >= rs->cap) { /* phase79 扩容 */
        int ncap = rs->cap ? rs->cap * 2 : 20;
        ukx_ref78 *nr = realloc(rs->r,
                                (size_t)ncap * sizeof(*nr));
        if (!nr) return;
        rs->r = nr; rs->cap = ncap;
    }
    r = &rs->r[rs->n];
    r->snap = malloc((size_t)len);
    if (!r->snap) return;
    memcpy(r->snap, k->mem + addr, (size_t)len);
    r->addr = (uint32_t)addr; r->len = (uint32_t)len;
    r->cur = NULL;
    rs->n++; rs->total += (uint32_t)len;
}
static void ukx_ref78_add_path(uk_kernel *k, ukx_refs78 *rs,
                               uint64_t addr) {
    uint32_t i;
    if (addr >> 32) return;
    for (i = 0; i < 4096; i++) {
        if (uk_mem_check(k, (uint32_t)addr + i, 1, 1)) return;
        if (!k->mem[addr + i]) {
            ukx_ref78_add(k, rs, addr, i + 1);
            return;
        }
    }
}
static void ukx_ref78_collect(uk_kernel *k, const uint8_t *sqe,
                              ukx_refs78 *rs,
                              uint32_t budget_bytes86,
                              int budget_regions86) {
    uint64_t off, addr;
    uint32_t len;
    memset(rs, 0, sizeof(*rs));
    /* phase86: 单 SQE 上界与批剩余预算取小 */
    rs->limit = budget_bytes86 < UKX_REF78_MAXBYTES
        ? budget_bytes86 : UKX_REF78_MAXBYTES;
    rs->limit_regions = budget_regions86 > 0
        ? budget_regions86 : 0;
    memcpy(&off, sqe + 8, 8);
    memcpy(&addr, sqe + 16, 8);
    memcpy(&len, sqe + 24, 4);
    switch (sqe[0]) {
    case 23: case 5: case 26: case 47: /* WRITE/WRITE_FIXED/
                               * SEND/SEND_ZC 数据 (phase80/82) */
        ukx_ref78_add(k, rs, addr, len);
        break;
    case 1: case 2: /* READV/WRITEV iovec 数组 (+WRITEV 段) */
        if (len <= 1024) { /* phase79 */
            ukx_ref78_add(k, rs, addr, (uint64_t)len * 16);
            if (sqe[0] == 2 && rs->n) {
                uint32_t j;
                for (j = 0; j < len; j++) {
                    uint64_t ip, il;
                    memcpy(&ip, rs->r[0].snap + j * 16, 8);
                    memcpy(&il, rs->r[0].snap + j * 16 + 8, 8);
                    ukx_ref78_add(k, rs, ip, il);
                }
            }
        }
        break;
    case 9: case 48: /* syscall_fail phase81/82: SENDMSG(_ZC) 引用面 —
             * msghdr(56) + name + iov 数组/段 + control
             * 全输入面入快照 (同批前序覆写不污染);
             * RECVMSG msghdr 为 in/out 写回面不快照
             * (换入/恢复会吞 namelen/controllen/flags
             * 写回), 登记边界。字段偏移同 uk_msghdr_read。 */
        ukx_ref78_add(k, rs, addr, 56);
        if (rs->n) {
            const uint8_t *mh = rs->r[0].snap;
            uint64_t name, iov, iovlen, ctrl, ctrllen;
            uint32_t namelen;
            memcpy(&name, mh, 8);
            memcpy(&namelen, mh + 8, 4);
            memcpy(&iov, mh + 16, 8);
            memcpy(&iovlen, mh + 24, 8);
            memcpy(&ctrl, mh + 32, 8);
            memcpy(&ctrllen, mh + 40, 8);
            if (name && namelen)
                ukx_ref78_add(k, rs, name, namelen);
            if (iovlen <= 1024) {
                int base81 = rs->n;
                ukx_ref78_add(k, rs, iov, iovlen * 16);
                if (rs->n > base81) {
                    uint32_t j;
                    const uint8_t *ia = rs->r[base81].snap;
                    for (j = 0; j < iovlen; j++) {
                        uint64_t ip, il;
                        memcpy(&ip, ia + j * 16, 8);
                        memcpy(&il, ia + j * 16 + 8, 8);
                        ukx_ref78_add(k, rs, ip, il);
                    }
                }
            }
            if (ctrl && ctrllen)
                ukx_ref78_add(k, rs, ctrl, ctrllen);
        }
        break;
    case 11: /* TIMEOUT timespec */
        ukx_ref78_add(k, rs, addr, 16);
        break;
    case 18: case 21: case 36: case 37:
        /* OPENAT/STATX/UNLINKAT/MKDIRAT 路径 */
        ukx_ref78_add_path(k, rs, addr);
        break;
    case 35: case 38: case 39:
        /* RENAMEAT/SYMLINKAT/LINKAT 双路径 (addr+off) */
        ukx_ref78_add_path(k, rs, addr);
        ukx_ref78_add_path(k, rs, off);
        break;
    case 51: { /* syscall_fail phase96: FUTEX_WAIT
                * 期望值字快照 (size 由 futex_flags
                * @28 定, 同批前序覆写不污染判定) */
        uint32_t ff96; memcpy(&ff96, sqe + 28, 4);
        ukx_ref78_add(k, rs, addr, 1ull << (ff96 & 3u));
        break; }
    case 53: /* syscall_fail phase97: FUTEX_WAITV
              * waitv 数组快照 (24B/条, 上界 128) */
        if (len <= 128)
            ukx_ref78_add(k, rs, addr, (uint64_t)len * 24);
        break;
    default:
        break;
    }
}
static void ukx_ref78_swap_in(uk_kernel *k, ukx_refs78 *rs) {
    int i;
    for (i = 0; i < rs->n; i++) {
        ukx_ref78 *r = &rs->r[i];
        r->cur = malloc(r->len);
        if (!r->cur) continue;
        if (ukx_gread(k, r->addr, r->cur, r->len) ||
            ukx_gwrite(k, r->addr, r->snap, r->len)) {
            free(r->cur); r->cur = NULL;
        }
    }
}
static void ukx_ref78_restore(uk_kernel *k, ukx_refs78 *rs) {
    int i;
    for (i = rs->n - 1; i >= 0; i--) {
        ukx_ref78 *r = &rs->r[i];
        if (r->cur) {
            (void)ukx_gwrite(k, r->addr, r->cur, r->len);
            free(r->cur); r->cur = NULL;
        }
    }
}
static void ukx_ref78_free(ukx_refs78 *rs) {
    int i;
    for (i = 0; i < rs->n; i++) {
        free(rs->r[i].snap); free(rs->r[i].cur);
        rs->r[i].snap = rs->r[i].cur = NULL;
    }
    free(rs->r); rs->r = NULL; /* phase79 */
    rs->n = 0; rs->cap = 0; rs->total = 0;
}
/* syscall_fail phase84: CQE 投递单源 (phase68 NODROP
 * 暂存保序 + phase70 CQE32 步长), enter 提交面与
 * RECV_MULTISHOT 武装服务面共用。只放行不变。 */
static int32_t ukx_cqe_post84(uk_kernel *k, int idx, uint32_t cq_head,
                              uint32_t *cq_tail_p, uint32_t cq_mask,
                              uint64_t user_data, int32_t res,
                              uint32_t flags) {
    uk_extra_state *s = uk_extra(k);
    uint32_t cq_tail = *cq_tail_p;
    if (s->uring[idx].cq_stash_len ||
        cq_tail - cq_head >= s->uring[idx].cq_entries) {
        uint32_t slot68;
        if (s->uring[idx].cq_stash_len >= 1024) {
            slot68 = s->uring[idx].cq_stash_head;
            s->uring[idx].cq_stash_head = (slot68 + 1) & 1023;
        } else {
            slot68 = (s->uring[idx].cq_stash_head +
                      s->uring[idx].cq_stash_len) & 1023;
            s->uring[idx].cq_stash_len++;
        }
        s->uring[idx].cq_stash[slot68].user_data = user_data;
        s->uring[idx].cq_stash[slot68].res = res;
        s->uring[idx].cq_stash[slot68].flags = flags;
        s->uring[idx].cq_overflow_total++;
        ukx_wr32(k, s->uring[idx].cq_ring + 16,
                 s->uring[idx].cq_overflow_total);
        ukx_wr32(k, s->uring[idx].sq_ring + 16,
                 ukx_rd32(k, s->uring[idx].sq_ring + 16) | 2u);
    } else {
        uint32_t cqi = (cq_tail & cq_mask);
        uint32_t cq_stride70 =
            (s->uring[idx].setup_flags & 2048u) ? 32u : 16u;
        uint8_t cqe[32];
        memset(cqe, 0, sizeof(cqe));
        ukx_put64(cqe, 0, user_data);
        uk_put32(cqe, 8, (uint32_t)res);
        uk_put32(cqe, 12, flags);
        if (ukx_gwrite(k, s->uring[idx].cq_ring + 20 +
                       cqi * cq_stride70, cqe, cq_stride70))
            return -UK_EFAULT;
        cq_tail++;
    }
    *cq_tail_p = cq_tail;
    return 0;
}
static int32_t ukx_uring_enter(uk_kernel *k, uint32_t fd,
                               uint32_t to_submit, uint32_t min_complete,
                               uint32_t flags, uint32_t sig,
                               uint32_t sigsz) {
    uk_extra_state *s = uk_extra(k); int idx;
    /* syscall_fail phase52: sibling GETEVENTS waiter 服务
     * 重派发 (uk_sock_waiter_servicing) 不重复记钩子,
     * min_complete 不足的 still 重派发防 FINDING 刷屏;
     * guest 真调用照常记录。只放行不变。 */
    if (!uk_sock_waiter_servicing)
        ukx_uring_hook(k, "io_uring_enter"); /* phase2 尝试即记录 */
    uint32_t sq_head, sq_tail, sq_mask, cq_head, cq_tail, cq_mask;
    uint32_t avail, n, i, submitted = 0;
    if (flags & ~0x3fu) return -UK_EINVAL; /* GETEVENTS1 SQ_WAKEUP2
        SQ_WAIT4 EXT_ARG8 REGISTERED_RING16 EXT_ARG_REG32
        (phase60 注册等待区偏移面) */
    if (flags & 16) { /* phase56: fd 为注册 offset */
        idx = ukx_ringfd_lookup(k, fd);
        if (idx < 0) return -UK_EBADF;
    } else {
        if (fd >= UK_NFD || !k->fds[fd].used ||
            k->fds[fd].kind != UK_FD_IOURING) return -UK_EBADF;
        idx = k->fds[fd].obj;
    }
    if (idx < 0 || idx >= UK_NURING || !s->uring[idx].used) return -UK_EBADF;
    /* syscall_fail phase61: R_DISABLED 环未 ENABLE_RINGS
     * 前 enter 全面 -EBADFD(77) (man io_uring_enter:
     * ring not in right state (enabled)), 提交/等待/
     * EXT_ARG(_REG) 同拒, SQ 不消费/CQ 不推进; 注册面
     * 不受限 (WAIT_ARG 区仍可注册)。旧面照常提交等待。
     * 只放行不变。 */
    if (!s->uring[idx].enabled) return -77; /* -EBADFD */
    /* syscall_fail phase54: EXT_ARG 超时形。sig 指向
     * io_uring_getevents_arg {u64 sigmask; u32 sigmask_sz;
     * u32 pad; u64 ts} (24B, ts 为 __kernel_timespec 指针),
     * sigsz 为结构大小。旧面恒 EINVAL。现真解析: 无
     * GETEVENTS/sigsz<24/pad 非零/sigmask_sz 异值/ts
     * 非法 EINVAL, 坏指针 EFAULT; ts 非空换算 timeout_ms
     * 入 block_req (sibling waiter deadline/主线程宿主
     * 重放同源), 到期 CQ<min_complete 回 -ETIME (末轮
     * uk_sock_final_timeout 面), 零超时立即 -ETIME 不
     * 阻塞。只放行不变。
     * syscall_fail phase55: sigmask 临时面真应用 (phase54
     * 登记缺口)。sigmask 为 sigset 指针, 坏指针 EFAULT;
     * 等待成立时 uk_poll_mask_install 原子替换本线程
     * mask (同 ppoll 面, per-thread 保存原 mask), 真
     * 返回恢复: 主线程 svc_thread 名单加 426, sibling
     * waiter 服务唤醒与 sig_send EINTR 唤醒按 tid 恢复。
     * 等待判定前查 pending: 有效 mask (临时面优先) 下
     * 可投递信号即 -EINTR 不入等待 (sibling 预 pending
     * 无服务重派发面, 旧面睡满超时); SIG_IGN/默认忽略
     * 不打断。等待期到达: sig_send 按临时 mask 判定
     * 唤醒 sibling, 主线程重放面 pending 查同回 EINTR。
     * 只放行不变。 */
    int64_t ext_timeout_ms = -1;
    int64_t ext_min_wait_ms = 0; /* phase64 */
    uint64_t ext_mask = 0; int have_ext_mask = 0;
    /* syscall_fail phase60: EXT_ARG_REG(32) 注册等待区面
     * (6.13, man io_uring_enter/register): sig 为区内
     * 字节偏移 (8 对齐), 区须先经 MEM_REGION WAIT_ARG
     * 在 R_DISABLED 期注册; reg_wait 64B {ts, min_wait_usec,
     * flags(IORING_REG_WAIT_TS=1), sigmask 指针, sigmask_sz,
     * pad[3], pad2[2]}, ts 内嵌非指针。与 EXT_ARG(8)
     * 互斥, 无 GETEVENTS/未注册区 EINVAL, 偏移越界/
     * 未对齐 EFAULT (man: 对齐失败通常 EFAULT), pad/
     * flags 异值 EINVAL; 解析结果同 EXT_ARG 入
     * ext_timeout_ms/ext_mask 同源等待面。只放行不变。 */
    if (flags & 32) {
        uint8_t w[64]; uint64_t sigmask; uint32_t wflags, msz;
        int64_t sec, nsec; int pi;
        if (!(flags & 1) || (flags & 8)) return -UK_EINVAL;
        if (!s->uring[idx].wait_region_size) return -UK_EINVAL;
        if ((sig & 7) || sig > s->uring[idx].wait_region_size ||
            s->uring[idx].wait_region_size - sig < 64)
            return -UK_EFAULT;
        /* SELinux 可执行机制 phase47: 脱钩等待区读 pin
         * 快照, 同址新映射内容不串扰; 活面同旧口径。
         * phase77: 脱钩子孙同读 pin。phase78: 判定
         * 改 per-proc 继承掩码 (无代际上界/pid 复用
         * 不误认), pid 名单只留账面。 */
        if (s->uring[idx].wait_region_detached ||
            uk_wait_pin_mask78(k, idx))
            memcpy(w, s->uring[idx].wait_region_pin + sig, 64);
        else if (ukx_gread(k, s->uring[idx].wait_region + sig,
                           w, 64))
            return -UK_EFAULT;
        memcpy(&sec, w, 8); memcpy(&nsec, w + 8, 8);
        /* syscall_fail phase64/65: min_wait_usec (w+16)
         * 批窗口执法: 统一口径见等待判定处 phase65
         * (部分完成只等批窗口, 零完成 max(ts,min_wait),
         * 无 TS 时 min_wait 本身为界)。只放行不变。 */
        { uint32_t min_wait_usec; memcpy(&min_wait_usec, w + 16, 4);
          ext_min_wait_ms = (min_wait_usec + 999) / 1000; }
        memcpy(&wflags, w + 20, 4);
        memcpy(&sigmask, w + 24, 8);
        memcpy(&msz, w + 32, 4);
        if (wflags & ~1u) return -UK_EINVAL;
        for (pi = 36; pi < 64; pi++)
            if (w[pi]) return -UK_EINVAL; /* pad/pad2 清零 */
        if ((sigmask && msz != 8) || (!sigmask && msz))
            return -UK_EINVAL;
        if (sigmask) {
            uint8_t mb[8];
            if (sigmask >> 32) return -UK_EFAULT;
            if (ukx_gread(k, (uint32_t)sigmask, mb, 8))
                return -UK_EFAULT;
            memcpy(&ext_mask, mb, 8);
            have_ext_mask = 1;
        }
        if (wflags & 1) { /* REG_WAIT_TS: ts 有效 */
            if (sec < 0 || nsec < 0 || nsec >= 1000000000)
                return -UK_EINVAL;
            ext_timeout_ms = sec > 1000000 ? 1000000000LL
                : sec * 1000 + (nsec + 999999) / 1000000;
        }
    }
    if (flags & 8) {
        uint8_t arg[24]; uint64_t sigmask, tsp;
        uint32_t sigmask_sz, min_wait_usec;
        if (!(flags & 1) || sigsz < 24) return -UK_EINVAL;
        if (ukx_gread(k, sig, arg, 24)) return -UK_EFAULT;
        memcpy(&sigmask, arg, 8);
        memcpy(&sigmask_sz, arg + 8, 4);
        /* syscall_fail phase65: getevents_arg +12 旧 pad
         * 位即 min_wait_usec (6.12 IORING_FEAT_MIN_TIMEOUT,
         * 旧面非零恒 EINVAL), 与 REG 面同源批窗口执法。 */
        memcpy(&min_wait_usec, arg + 12, 4);
        ext_min_wait_ms = (min_wait_usec + 999) / 1000;
        memcpy(&tsp, arg + 16, 8);
        if ((sigmask && sigmask_sz != 8) ||
            (!sigmask && sigmask_sz)) return -UK_EINVAL;
        if (sigmask) { /* phase55: 读临时 mask 本体 */
            uint8_t mb[8];
            if (sigmask >> 32) return -UK_EFAULT;
            if (ukx_gread(k, (uint32_t)sigmask, mb, 8))
                return -UK_EFAULT;
            memcpy(&ext_mask, mb, 8);
            have_ext_mask = 1;
        }
        if (tsp) {
            uint8_t tsb[16]; int64_t sec, nsec;
            if (tsp >> 32) return -UK_EFAULT;
            if (ukx_gread(k, (uint32_t)tsp, tsb, 16))
                return -UK_EFAULT;
            memcpy(&sec, tsb, 8); memcpy(&nsec, tsb + 8, 8);
            if (sec < 0 || nsec < 0 || nsec >= 1000000000)
                return -UK_EINVAL;
            ext_timeout_ms = sec > 1000000 ? 1000000000LL
                : sec * 1000 + (nsec + 999999) / 1000000;
        }
    }
    if (!s->uring[idx].sq_ring || !s->uring[idx].cq_ring ||
        !s->uring[idx].sqes)
        return -UK_EINVAL; /* 环未 mmap */
    sq_head = ukx_rd32(k, s->uring[idx].sq_ring + 0);
    sq_tail = ukx_rd32(k, s->uring[idx].sq_ring + 4);
    sq_mask = ukx_rd32(k, s->uring[idx].sq_ring + 8);
    cq_head = ukx_rd32(k, s->uring[idx].cq_ring + 0);
    cq_tail = ukx_rd32(k, s->uring[idx].cq_ring + 4);
    cq_mask = ukx_rd32(k, s->uring[idx].cq_ring + 8);
    /* syscall_fail phase68: NODROP 暂存 flush — guest
     * 消费腾空后 enter (含 to_submit=0) 按序回填,
     * 先于新提交保序; sq CQ_OVERFLOW 标志随暂存
     * 非空同步, cq overflow 累计数字段回写。
     * 只放行不变。 */
    { uint32_t flushed68 = 0;
      /* syscall_fail phase70: CQE32(2048) 步长 32,
       * big_cqe 后 16B 清零同写; 缺省步长 16 不变。 */
      uint32_t cq_stride70 =
          (s->uring[idx].setup_flags & 2048u) ? 32u : 16u;
      while (s->uring[idx].cq_stash_len &&
             cq_tail - cq_head < s->uring[idx].cq_entries) {
          uint8_t cqe[32];
          memset(cqe, 0, sizeof(cqe));
          ukx_put64(cqe, 0, s->uring[idx].cq_stash[
              s->uring[idx].cq_stash_head].user_data);
          uk_put32(cqe, 8, (uint32_t)s->uring[idx].cq_stash[
              s->uring[idx].cq_stash_head].res);
          uk_put32(cqe, 12, s->uring[idx].cq_stash[
              s->uring[idx].cq_stash_head].flags);
          if (ukx_gwrite(k, s->uring[idx].cq_ring + 20 +
                         (cq_tail & cq_mask) * cq_stride70,
                         cqe, cq_stride70))
              return -UK_EFAULT;
          cq_tail++;
          s->uring[idx].cq_stash_head =
              (s->uring[idx].cq_stash_head + 1) & 1023;
          s->uring[idx].cq_stash_len--;
          flushed68++;
      }
      if (flushed68 && s->uring[idx].eventfd_obj >= 0 &&
          s->uring[idx].eventfd_obj < UK_NEVENTFD &&
          k->eventfds[s->uring[idx].eventfd_obj].used) {
          k->eventfds[s->uring[idx].eventfd_obj].counter +=
              flushed68;
          k->eventfds[s->uring[idx].eventfd_obj].gen++;
      }
      { uint32_t sqf = ukx_rd32(k, s->uring[idx].sq_ring + 16);
        if (s->uring[idx].cq_stash_len) sqf |= 2u;
        else sqf &= ~2u;
        /* syscall_fail phase88: SQPOLL 线程模型恒醒
         * (idle 睡眠未建模), NEED_WAKEUP(1) 恒清。 */
        if (s->uring[idx].setup_flags & 2u) sqf &= ~1u;
        ukx_wr32(k, s->uring[idx].sq_ring + 16, sqf); }
      ukx_wr32(k, s->uring[idx].cq_ring + 16,
               s->uring[idx].cq_overflow_total); }
    /* syscall_fail phase84: RECV_MULTISHOT 武装服务 —
     * 每次 enter (含 to_submit=0/GETEVENTS 重派发) 先
     * drain 武装表: 有数据逐条投 F_MORE CQE, EAGAIN
     * 保持武装无 CQE, 缓冲耗尽/EOF/错误投终局解武装。
     * 投递计数入 eventfd 面不入 submitted 返回值。
     * 只放行不变。 */
    { int mi84; uint32_t armed_posted84 = 0;
      for (mi84 = 0; mi84 < 4; mi84++) {
          int32_t res84[34]; uint32_t fl84[34];
          int cnt84, j84, armed84;
          if (!s->uring[idx].ms84[mi84].used) continue;
          if (!ukx_armed_fd_ok_cve85(k,
                  s->uring[idx].ms84[mi84].fd,
                  s->uring[idx].ms84[mi84].fd_gen_cve85)) {
              /* CVE phase85: 武装 fd 已关/同号复用/跨进程
               * 异文件 — 终局 -EBADF 解武装, 不 drain
               * 复用号的新 socket 数据入供给缓冲。 */
              if (ukx_cqe_post84(k, idx, cq_head, &cq_tail,
                      cq_mask,
                      s->uring[idx].ms84[mi84].user_data,
                      -UK_EBADF, 0))
                  return -UK_EFAULT;
              s->uring[idx].ms84[mi84].used = 0;
              ukx_armed_copy_release100(k,
                  &s->uring[idx].ms84[mi84].copy100);
              armed_posted84++;
              continue;
          }
          /* phase105: READ_MS 同表服务, off 推进回写 */
          cnt84 = s->uring[idx].ms84[mi84].is_read105
              ? ukx_read105_drain(k, idx,
                    s->uring[idx].ms84[mi84].fd,
                    s->uring[idx].ms84[mi84].bgid,
                    s->uring[idx].ms84[mi84].len_cap,
                    s->uring[idx].ms84[mi84].msg_flags,
                    &s->uring[idx].ms84[mi84].off105,
                    res84, fl84, 34, &armed84)
              : ukx_ms84_drain(k, idx,
                    s->uring[idx].ms84[mi84].fd,
                    s->uring[idx].ms84[mi84].bgid,
                    s->uring[idx].ms84[mi84].msg_flags,
                    s->uring[idx].ms84[mi84].len_cap,
                    res84, fl84, 34, &armed84);
          for (j84 = 0; j84 < cnt84; j84++) {
              if (ukx_cqe_post84(k, idx, cq_head, &cq_tail,
                      cq_mask, s->uring[idx].ms84[mi84].user_data,
                      res84[j84], fl84[j84]))
                  return -UK_EFAULT;
              armed_posted84++;
          }
          if (!armed84) { s->uring[idx].ms84[mi84].used = 0;
              ukx_armed_copy_release100(k,
                  &s->uring[idx].ms84[mi84].copy100); }
      }
      if (armed_posted84 && s->uring[idx].eventfd_obj >= 0 &&
          s->uring[idx].eventfd_obj < UK_NEVENTFD &&
          k->eventfds[s->uring[idx].eventfd_obj].used) {
          k->eventfds[s->uring[idx].eventfd_obj].counter +=
              armed_posted84;
          k->eventfds[s->uring[idx].eventfd_obj].gen++;
      } }
    /* syscall_fail phase87: POLL_ADD 武装服务 — 每次
     * enter (含 to_submit=0) 先查武装表: 就绪投
     * res=revents (ERR/HUP 恒报), multishot 带
     * F_MORE 常驻 (电平口径, 仍就绪下 enter 再投),
     * 单发投后解武装, fd 已关终局 -EBADF 解武装,
     * 未就绪无 CQE 保持武装。投递入 eventfd 面不入
     * submitted。只放行不变。 */
    { int pi87; uint32_t poll_posted87 = 0;
      for (pi87 = 0; pi87 < 4; pi87++) {
          int32_t pfd87; uint16_t rev87; uint32_t masked87;
          if (!s->uring[idx].poll87[pi87].used) continue;
          pfd87 = s->uring[idx].poll87[pi87].fd;
          if (!ukx_armed_fd_ok_cve85(k, pfd87,
                  s->uring[idx].poll87[pi87].fd_gen_cve85)) {
              /* CVE phase85: 已关/同号复用/跨进程异文件
               * 同终局 -EBADF 解武装 (旧面只查 used,
               * 复用号新文件就绪误投旧 user_data)。 */
              if (ukx_cqe_post84(k, idx, cq_head, &cq_tail,
                      cq_mask,
                      s->uring[idx].poll87[pi87].user_data,
                      -UK_EBADF, 0))
                  return -UK_EFAULT;
              s->uring[idx].poll87[pi87].used = 0;
              ukx_armed_copy_release100(k,
                  &s->uring[idx].poll87[pi87].copy100);
              poll_posted87++;
              continue;
          }
          rev87 = uk_poll_rev(k, &k->fds[pfd87], NULL);
          masked87 = rev87 &
              (s->uring[idx].poll87[pi87].events | 0x18u);
          if (!masked87) continue;
          if (ukx_cqe_post84(k, idx, cq_head, &cq_tail,
                  cq_mask,
                  s->uring[idx].poll87[pi87].user_data,
                  (int32_t)masked87,
                  s->uring[idx].poll87[pi87].multishot
                      ? 2u : 0u))
              return -UK_EFAULT;
          poll_posted87++;
          if (!s->uring[idx].poll87[pi87].multishot) {
              s->uring[idx].poll87[pi87].used = 0;
              ukx_armed_copy_release100(k,
                  &s->uring[idx].poll87[pi87].copy100);
          }
      }
      if (poll_posted87 && s->uring[idx].eventfd_obj >= 0 &&
          s->uring[idx].eventfd_obj < UK_NEVENTFD &&
          k->eventfds[s->uring[idx].eventfd_obj].used) {
          k->eventfds[s->uring[idx].eventfd_obj].counter +=
              poll_posted87;
          k->eventfds[s->uring[idx].eventfd_obj].gen++;
      } }
    /* syscall_fail phase89/90: SPLICE/TEE 武装服务
     * — 每次
     * enter (含 to_submit=0) 先重执武装 SQE: 仍阻塞
     * (-EAGAIN+block_req) 保持武装无 CQE 且清
     * block_req 不登记外层重放, 完成/错误投终局 CQE
     * 解武装 (fd 已关 exec 回 -EBADF 同终局)。投递
     * 入 eventfd 面不入 submitted。只放行不变。 */
    { int si89; uint32_t splice_posted89 = 0;
      for (si89 = 0; si89 < 4; si89++) {
          int32_t r89; uk_block_req saved89;
          uint64_t ud89;
          if (!s->uring[idx].splice89[si89].used) continue;
          { int32_t fd2_86; /* CVE phase86 双 fd 身份 */
            memcpy(&fd2_86,
                   s->uring[idx].splice89[si89].sqe + 44, 4);
            if (!ukx_snapshot_fd_ok_cve86(k, idx,
                    s->uring[idx].splice89[si89].sqe,
                    s->uring[idx].splice89[si89].fd_cve86,
                    s->uring[idx].splice89[si89]
                        .fd_gen_cve86) ||
                fd2_86 != s->uring[idx].splice89[si89]
                              .fd2_cve86 ||
                !ukx_armed_fd_ok_cve85(k, fd2_86,
                    s->uring[idx].splice89[si89]
                        .fd2_gen_cve86)) {
                memcpy(&ud89,
                       s->uring[idx].splice89[si89].sqe + 32, 8);
                s->uring[idx].splice89[si89].used = 0;
                ukx_armed_copy_release100(k,
                    &s->uring[idx].splice89[si89].copy100);
                ukx_armed_copy_release100(k,
                    &s->uring[idx].splice89[si89].copy2_100);
                if (ukx_cqe_post84(k, idx, cq_head, &cq_tail,
                        cq_mask, ud89, -UK_EBADF, 0))
                    return -UK_EFAULT;
                splice_posted89++;
                continue;
            } }
          saved89 = k->block_req; k->block_req.kind = 0;
          s->uring[idx].last_cqe_flags84 = 0;
          /* intercept phase138: perm 已消费面跳过复检 */
          if (s->uring[idx].splice89[si89].perm_done138)
              uk_fan_perm_skip138++;
          r89 = ukx_uring_exec(k, idx,
                  s->uring[idx].splice89[si89].sqe);
          if (s->uring[idx].splice89[si89].perm_done138)
              uk_fan_perm_skip138--;
          if (r89 == -UK_EAGAIN && k->block_req.kind) {
              /* intercept phase138: ALLOW 消费后内层
               * 阻塞 (kind!=15) 记 perm 已裁决, 下轮
               * 重执不生成第二 ACCESS_PERM 事件。 */
              if (k->block_req.kind != 15)
                  s->uring[idx].splice89[si89]
                      .perm_done138 = 1;
              k->block_req = saved89; /* 仍阻塞保持武装 */
              continue;
          }
          k->block_req = saved89;
          memcpy(&ud89, s->uring[idx].splice89[si89].sqe + 32, 8);
          s->uring[idx].splice89[si89].used = 0;
          ukx_armed_copy_release100(k,
              &s->uring[idx].splice89[si89].copy100);
          ukx_armed_copy_release100(k,
              &s->uring[idx].splice89[si89].copy2_100);
          if (ukx_cqe_post84(k, idx, cq_head, &cq_tail,
                  cq_mask, ud89, r89,
                  s->uring[idx].last_cqe_flags84))
              return -UK_EFAULT;
          splice_posted89++;
      }
      if (splice_posted89 && s->uring[idx].eventfd_obj >= 0 &&
          s->uring[idx].eventfd_obj < UK_NEVENTFD &&
          k->eventfds[s->uring[idx].eventfd_obj].used) {
          k->eventfds[s->uring[idx].eventfd_obj].counter +=
              splice_posted89;
          k->eventfds[s->uring[idx].eventfd_obj].gen++;
      } }
    /* syscall_fail phase96: WAITID/FUTEX_WAIT 武装
     * 服务 — 每次 enter (含 to_submit=0) 先重执
     * 武装 SQE: 仍等待 (-EAGAIN+block_req) 保持
     * 武装无 CQE 且清 block_req 不登记外层重放,
     * 完成/错误投终局 CQE 解武装。投递入
     * eventfd 面不入 submitted。同 splice89
     * 口径。只放行不变。 */
    { int wi96; uint32_t wait_posted96 = 0;
      for (wi96 = 0; wi96 < 4; wi96++) {
          int32_t r96; uk_block_req saved96;
          uint64_t ud96;
          if (!s->uring[idx].wait96[wi96].used) continue;
          if (s->uring[idx].wait96[wi96].fd_cve86 != -2 &&
              !ukx_snapshot_fd_ok_cve86(k, idx,
                  s->uring[idx].wait96[wi96].sqe,
                  s->uring[idx].wait96[wi96].fd_cve86,
                  s->uring[idx].wait96[wi96].fd_gen_cve86)) {
              /* CVE phase86: WAITID P_PIDFD 身份不符终局 */
              memcpy(&ud96,
                     s->uring[idx].wait96[wi96].sqe + 32, 8);
              s->uring[idx].wait96[wi96].used = 0;
              ukx_armed_copy_release100(k,
                  &s->uring[idx].wait96[wi96].copy100);
              if (ukx_cqe_post84(k, idx, cq_head, &cq_tail,
                      cq_mask, ud96, -UK_EBADF, 0))
                  return -UK_EFAULT;
              wait_posted96++;
              continue;
          }
          saved96 = k->block_req; k->block_req.kind = 0;
          s->uring[idx].last_cqe_flags84 = 0;
          if (s->uring[idx].wait96[wi96].sqe[0] == 51) {
              /* syscall_fail phase113: FUTEX_WAIT
               * 武装服务不重执 case51 (SQE 已快照,
               * 武装后改写 ring val/addr/mask/udata
               * 不污染; 服务重执复检 uaddr 可访问性
               * 使 wake 后 munmap 终局 -EFAULT、
               * 武装中 munmap 亦终局, 真等待者已
               * 入队不因解除映射取消), wake 标记
               * 回 res0, 未标记保持武装。同 WAITV
               * phase107 口径。只放行不变。 */
              uint8_t wm113 =
                  s->uring[idx].wait96[wi96].sqe[62];
              r96 = wm113 ? 0 : -UK_EAGAIN;
              if (!wm113) k->block_req.kind = 4;
          } else if (s->uring[idx].wait96[wi96].sqe[0] == 53) {
              /* phase107: WAITV 武装服务不重执 guest
               * 数组 (条目已快照入槽, 武装后改写
               * val/uaddr/reserved 不终局; move 后
               * 新址现值与 val 不符亦保持武装同
               * 真 requeue 口径), wake 标记回索引,
               * 未标记保持武装。只放行不变。 */
              uint8_t wm107 =
                  s->uring[idx].wait96[wi96].sqe[62];
              r96 = wm107 ? (int32_t)wm107 - 1
                          : -UK_EAGAIN;
              if (!wm107) k->block_req.kind = 4;
          } else
          r96 = ukx_uring_exec(k, idx,
                  s->uring[idx].wait96[wi96].sqe);
          if (r96 == -UK_EAGAIN && k->block_req.kind) {
              k->block_req = saved96; /* 仍等待保持武装 */
              continue;
          }
          k->block_req = saved96;
          memcpy(&ud96, s->uring[idx].wait96[wi96].sqe + 32, 8);
          s->uring[idx].wait96[wi96].used = 0;
          ukx_armed_copy_release100(k,
              &s->uring[idx].wait96[wi96].copy100);
          if (ukx_cqe_post84(k, idx, cq_head, &cq_tail,
                  cq_mask, ud96, r96,
                  s->uring[idx].last_cqe_flags84))
              return -UK_EFAULT;
          wait_posted96++;
      }
      if (wait_posted96 && s->uring[idx].eventfd_obj >= 0 &&
          s->uring[idx].eventfd_obj < UK_NEVENTFD &&
          k->eventfds[s->uring[idx].eventfd_obj].used) {
          k->eventfds[s->uring[idx].eventfd_obj].counter +=
              wait_posted96;
          k->eventfds[s->uring[idx].eventfd_obj].gen++;
      } }
    /* syscall_fail phase99: EPOLL_WAIT/ACCEPT 武装
     * 服务 — 每次 enter (含 to_submit=0) 先重执
     * 武装 SQE: 仍未就绪/无待连接 (-EAGAIN+
     * block_req) 保持武装无 CQE 且清 block_req
     * 不登记外层重放, 就绪/有连接/错误投终局
     * CQE 解武装。投递入 eventfd 面不入
     * submitted。同 wait96 口径。只放行不变。 */
    { int wi99; uint32_t wait_posted99 = 0;
      for (wi99 = 0; wi99 < 4; wi99++) {
          int32_t r99; uk_block_req saved99;
          uint64_t ud99;
          if (!s->uring[idx].wait99[wi99].used) continue;
          if (!ukx_snapshot_fd_ok_cve86(k, idx,
                  s->uring[idx].wait99[wi99].sqe,
                  s->uring[idx].wait99[wi99].fd_cve86,
                  s->uring[idx].wait99[wi99].fd_gen_cve86)) {
              /* CVE phase86: 身份不符终局 -EBADF 解武装 */
              memcpy(&ud99,
                     s->uring[idx].wait99[wi99].sqe + 32, 8);
              s->uring[idx].wait99[wi99].used = 0;
              ukx_armed_copy_release100(k,
                  &s->uring[idx].wait99[wi99].copy100);
              if (ukx_cqe_post84(k, idx, cq_head, &cq_tail,
                      cq_mask, ud99, -UK_EBADF, 0))
                  return -UK_EFAULT;
              wait_posted99++;
              continue;
          }
          /* phase102: ACCEPT multishot 服务面 —
           * 成功投 CQE flags F_MORE(2) 且保持武装,
           * 同 enter 内 drain 待连接 (上界 32, 下
           * enter 续), 无待连接保持武装无 CQE,
           * 错误终局 flags0 解武装。单发/EPOLL_WAIT
           * 同旧面一轮终局。只放行不变。 */
          { uint16_t iop102; int multi102, drain102;
            memcpy(&iop102,
                   s->uring[idx].wait99[wi99].sqe + 2, 2);
            multi102 = s->uring[idx].wait99[wi99].sqe[0] == 13
                && iop102 == 1;
            for (drain102 = 0; drain102 < 32; drain102++) {
              saved99 = k->block_req; k->block_req.kind = 0;
              s->uring[idx].last_cqe_flags84 = 0;
              r99 = ukx_uring_exec(k, idx,
                      s->uring[idx].wait99[wi99].sqe);
              if (r99 == -UK_EAGAIN && k->block_req.kind) {
                  k->block_req = saved99; /* 仍等待保持武装 */
                  break;
              }
              k->block_req = saved99;
              memcpy(&ud99,
                     s->uring[idx].wait99[wi99].sqe + 32, 8);
              if (multi102 && r99 >= 0) {
                  if (ukx_cqe_post84(k, idx, cq_head,
                          &cq_tail, cq_mask, ud99, r99, 2u))
                      return -UK_EFAULT;
                  wait_posted99++;
                  continue; /* 常驻 drain 下一连接 */
              }
              s->uring[idx].wait99[wi99].used = 0;
              ukx_armed_copy_release100(k,
                  &s->uring[idx].wait99[wi99].copy100);
              if (ukx_cqe_post84(k, idx, cq_head, &cq_tail,
                      cq_mask, ud99, r99,
                      s->uring[idx].last_cqe_flags84))
                  return -UK_EFAULT;
              wait_posted99++;
              break;
            } }
      }
      if (wait_posted99 && s->uring[idx].eventfd_obj >= 0 &&
          s->uring[idx].eventfd_obj < UK_NEVENTFD &&
          k->eventfds[s->uring[idx].eventfd_obj].used) {
          k->eventfds[s->uring[idx].eventfd_obj].counter +=
              wait_posted99;
          k->eventfds[s->uring[idx].eventfd_obj].gen++;
      } }
    /* syscall_fail phase100: CONNECT 武装服务 —
     * 每次 enter (含 to_submit=0) 先重执武装
     * SQE: 仍未完成 (-EAGAIN+block_req) 保持
     * 武装无 CQE 且清 block_req 不登记外层
     * 重放, 完成/错误投终局 CQE 解武装。投递
     * 入 eventfd 面不入 submitted。同 wait99
     * 口径。只放行不变。 */
    { int ci100; uint32_t conn_posted100 = 0;
      for (ci100 = 0; ci100 < 4; ci100++) {
          int32_t r100; uk_block_req saved100;
          uint64_t ud100;
          if (!s->uring[idx].conn100[ci100].used) continue;
          if (!ukx_snapshot_fd_ok_cve86(k, idx,
                  s->uring[idx].conn100[ci100].sqe,
                  s->uring[idx].conn100[ci100].fd_cve86,
                  s->uring[idx].conn100[ci100].fd_gen_cve86)) {
              /* CVE phase86: 身份不符终局 -EBADF 解武装 */
              memcpy(&ud100,
                     s->uring[idx].conn100[ci100].sqe + 32, 8);
              s->uring[idx].conn100[ci100].used = 0;
              ukx_armed_copy_release100(k,
                  &s->uring[idx].conn100[ci100].copy100);
              if (ukx_cqe_post84(k, idx, cq_head, &cq_tail,
                      cq_mask, ud100, -UK_EBADF, 0))
                  return -UK_EFAULT;
              conn_posted100++;
              continue;
          }
          saved100 = k->block_req; k->block_req.kind = 0;
          s->uring[idx].last_cqe_flags84 = 0;
          r100 = ukx_uring_exec(k, idx,
                  s->uring[idx].conn100[ci100].sqe);
          /* phase101: 非阻塞三形 (-EAGAIN/
           * -EINPROGRESS(115)/-EALREADY(114)) 同
           * 阻塞面保持武装; 武装期间已连通 (直连
           * syscall 先完成/hostfd 完成面) 重执
           * -EISCONN(106) 映射 res=0 终局, 首投
           * 已连接仍 -EISCONN 不经此面。 */
          if ((r100 == -UK_EAGAIN || r100 == -115 ||
               r100 == -114) && k->block_req.kind) {
              k->block_req = saved100; /* 仍未完成保持武装 */
              continue;
          }
          if (r100 == -106) r100 = 0; /* phase101 */
          k->block_req = saved100;
          memcpy(&ud100, s->uring[idx].conn100[ci100].sqe + 32, 8);
          s->uring[idx].conn100[ci100].used = 0;
          ukx_armed_copy_release100(k,
              &s->uring[idx].conn100[ci100].copy100);
          if (ukx_cqe_post84(k, idx, cq_head, &cq_tail,
                  cq_mask, ud100, r100,
                  s->uring[idx].last_cqe_flags84))
              return -UK_EFAULT;
          conn_posted100++;
      }
      if (conn_posted100 && s->uring[idx].eventfd_obj >= 0 &&
          s->uring[idx].eventfd_obj < UK_NEVENTFD &&
          k->eventfds[s->uring[idx].eventfd_obj].used) {
          k->eventfds[s->uring[idx].eventfd_obj].counter +=
              conn_posted100;
          k->eventfds[s->uring[idx].eventfd_obj].gen++;
      } }
    /* intercept phase117: perm 武装服务 — 每次
     * enter (含 to_submit=0) 先重执武装 SQE: 仍
     * 未裁决 (-EAGAIN+kind15) 保持武装无 CQE,
     * ALLOW 完成/DENY -EPERM/错误投终局 CQE 解
     * 武装。OPENAT dirfd=-100 无身份面跳过钉版
     * 校验。投递入 eventfd 面不入 submitted。
     * 同 conn100 口径。只放行不变。 */
    { int pi117; uint32_t perm_posted117 = 0;
      for (pi117 = 0; pi117 < 4; pi117++) {
          int32_t r117; uk_block_req saved117;
          uint64_t ud117;
          if (!s->uring[idx].perm117[pi117].used) continue;
          if (s->uring[idx].perm117[pi117].fd_cve86 != -100 &&
              !ukx_snapshot_fd_ok_cve86(k, idx,
                  s->uring[idx].perm117[pi117].sqe,
                  s->uring[idx].perm117[pi117].fd_cve86,
                  s->uring[idx].perm117[pi117]
                      .fd_gen_cve86)) {
              memcpy(&ud117,
                     s->uring[idx].perm117[pi117].sqe + 32, 8);
              s->uring[idx].perm117[pi117].used = 0;
              ukx_armed_copy_release100(k,
                  &s->uring[idx].perm117[pi117].copy100);
              if (ukx_cqe_post84(k, idx, cq_head, &cq_tail,
                      cq_mask, ud117, -UK_EBADF, 0))
                  return -UK_EFAULT;
              perm_posted117++;
              continue;
          }
          saved117 = k->block_req; k->block_req.kind = 0;
          s->uring[idx].last_cqe_flags84 = 0;
          r117 = ukx_uring_exec(k, idx,
                  s->uring[idx].perm117[pi117].sqe);
          if (r117 == -UK_EAGAIN &&
              k->block_req.kind == 15) {
              k->block_req = saved117; /* 未裁决保持武装 */
              continue;
          }
          k->block_req = saved117;
          memcpy(&ud117,
                 s->uring[idx].perm117[pi117].sqe + 32, 8);
          s->uring[idx].perm117[pi117].used = 0;
          ukx_armed_copy_release100(k,
              &s->uring[idx].perm117[pi117].copy100);
          if (ukx_cqe_post84(k, idx, cq_head, &cq_tail,
                  cq_mask, ud117, r117,
                  s->uring[idx].last_cqe_flags84))
              return -UK_EFAULT;
          perm_posted117++;
      }
      if (perm_posted117 && s->uring[idx].eventfd_obj >= 0 &&
          s->uring[idx].eventfd_obj < UK_NEVENTFD &&
          k->eventfds[s->uring[idx].eventfd_obj].used) {
          k->eventfds[s->uring[idx].eventfd_obj].counter +=
              perm_posted117;
          k->eventfds[s->uring[idx].eventfd_obj].gen++;
      } }
    avail = sq_tail - sq_head;
    /* syscall_fail phase88: SQPOLL(2) 环 enter 边界服务
     * — poll 线程消费全部待处理 SQE (含非固定文件,
     * SQPOLL_NONFIXED 面), to_submit 不限量 (guest
     * 只 bump tail + enter(0)/GETEVENTS/SQ_WAKEUP
     * 即可完成); 返回消费数。无异步线程, 消费时点
     * 同 ms84/poll87 武装服务口径。只放行不变。 */
    n = (s->uring[idx].setup_flags & 2u) ? avail
        : (to_submit < avail ? to_submit : avail);
    /* syscall_fail phase72: IOSQE_IO_LINK(4)/HARDLINK(8)
     * 链面 — 同步序执行即依赖序; LINK 前置完成 res<0
     *  sever 链, 余链 SQE 不执行 CQE -ECANCELED(125)
     * 直至链尾 (无 LINK/HARDLINK 标志条); HARDLINK
     * 前置失败不 sever。链限单次 enter 批。只放行。 */
    { int link_cancel72 = 0;
    /* syscall_fail phase75: SUBMIT_STABLE(1<<2) 批快照 —
     * enter 先把本批全部 SQE (含 sq array 间接形) 拷入
     * 宿主快照再逐条执行; 同批前序 IO 写坏后序 SQE
     * 槽/sq array 不改变后序提交形 (旧面逐条现读会被
     * 覆写污染)。全部执行同步完成于 enter 返回前,
     * buffer/iovec 数据提交返回时已消费, guest 可立即
     * 改/复用。读失败仍在该条位置回 EFAULT (前序已
     * 执行口径不变)。只放行不变。 */
    struct { uint8_t sqe[64]; uint32_t sqi; int rd_ok;
             ukx_refs78 refs; /* phase78 */ }
        *snap75 = NULL;
    if (n) {
        uint32_t j75;
        uint32_t batch86_bytes = 0; /* phase86 批预算账 */
        int batch86_regions = 0;
        snap75 = malloc((size_t)n * sizeof(*snap75));
        if (!snap75) return -UK_ENOMEM;
        for (j75 = 0; j75 < n; j75++) {
            uint32_t sqi75 = (s->uring[idx].setup_flags & 65536u)
                ? ((sq_head + j75) & sq_mask)
                : ukx_rd32(k, s->uring[idx].sq_ring + 24 +
                           ((sq_head + j75) & sq_mask) * 4);
            snap75[j75].sqi = sqi75;
            snap75[j75].rd_ok = 1;
            if (sqi75 < s->uring[idx].sq_entries &&
                ukx_gread(k, s->uring[idx].sqes + sqi75 *
                          ((s->uring[idx].setup_flags & 1024u)
                           ? 128u : 64u), snap75[j75].sqe, 64))
                snap75[j75].rd_ok = 0;
            /* phase78: 引用数据同批快照; phase86: 批
             * 总预算 (32MiB/8192 区) 逐 SQE 扣减 */
            if (snap75[j75].rd_ok &&
                sqi75 < s->uring[idx].sq_entries) {
                ukx_ref78_collect(k, snap75[j75].sqe,
                    &snap75[j75].refs,
                    UKX_REF86_BATCH_MAXBYTES - batch86_bytes,
                    UKX_REF86_BATCH_MAXREGIONS -
                        batch86_regions);
                batch86_bytes += snap75[j75].refs.total;
                batch86_regions += snap75[j75].refs.n;
            } else
                memset(&snap75[j75].refs, 0,
                       sizeof(snap75[j75].refs));
        }
    }
    for (i = 0; i < n; i++) {
        uint32_t sqi = snap75[i].sqi;
        uint8_t sqe[64]; int32_t res; uint64_t user_data;
        int zc82 = 0; /* phase82: 已执行 SEND_ZC 双 CQE */
        int msg106 = 0; /* intercept phase106 自环双 CQE */
        /* syscall_fail phase84: 本条 SQE 投递表 (单发 1/
         * ZC 双 CQE/multishot drain 多 CQE 或武装零 CQE) */
        int32_t post_res84[34]; uint32_t post_fl84[34];
        uint64_t post_ud85[34]; int have_ud85 = 0; /* phase85 */
        int npost84 = -1; /* -1: 走 res 单发口径 */
        if (sqi >= s->uring[idx].sq_entries) { res = -UK_EINVAL; }
        else {
            if (!snap75[i].rd_ok) {
                uint32_t j78;
                for (j78 = 0; j78 < n; j78++)
                    ukx_ref78_free(&snap75[j78].refs);
                free(snap75);
                return -UK_EFAULT; }
            memcpy(sqe, snap75[i].sqe, 64);
            /* syscall_fail phase62: restrictions SQE 执法
             * (启用后; enter 已保证 enabled)。opcode 未
             * allowlist/required flag 缺失/flag 超
             * allowed|required 均 CQE -EACCES(13), 同
             * io_check_restriction; required 隐含 allowed。
             * guest 自设限制, SELinux 只放行不变。 */
            if (link_cancel72) res = -125; /* -ECANCELED */
            else if (s->uring[idx].restr_registered &&
                (sqe[0] >= 64 ||
                 !(s->uring[idx].restr_sqe_ops &
                   (1ull << sqe[0])) ||
                 (sqe[1] & s->uring[idx].restr_flags_required) !=
                     s->uring[idx].restr_flags_required ||
                 (sqe[1] & ~(s->uring[idx].restr_flags_allowed |
                             s->uring[idx].restr_flags_required))))
                res = -13; /* -EACCES */
            else { /* phase78: 快照换入/恢复现值 */
                uint16_t iop84; memcpy(&iop84, sqe + 2, 2);
                ukx_ref78_swap_in(k, &snap75[i].refs);
                s->uring[idx].last_cqe_flags84 = 0; /* phase84 */
                if (sqe[0] == 14) {
                    /* syscall_fail phase85: ASYNC_CANCEL 提交
                     * 面 — addr=目标 user_data, fd=FD 键,
                     * len=OP 键 opcode, rwf=cancel_flags;
                     * personality/SQE flags 校验同 exec 口径
                     * (BUFFER_SELECT 不许); 被取消武装逐个
                     * 先投终局 -ECANCELED, 本条 CQE 末投
                     * res 0 (取消 >=1) / -ENOENT (无匹配) /
                     * 校验负 errno。链 res 取本条 res。 */
                    int32_t fd85; uint16_t pers85;
                    uint32_t len85, rwf85; uint64_t addr85;
                    uint64_t cud85[28] /* intercept phase118 */; int32_t nc85; int j85; /* phase87 */
                    memcpy(&fd85, sqe + 4, 4);
                    memcpy(&addr85, sqe + 16, 8);
                    memcpy(&len85, sqe + 24, 4);
                    memcpy(&rwf85, sqe + 28, 4);
                    memcpy(&pers85, sqe + 42, 2);
                    res = 0; npost84 = 0;
                    if (sqe[1] & ~0x7fu) res = -UK_EINVAL;
                    else if (sqe[1] & 32u) res = -UK_EINVAL;
                    else if (pers85) {
                        int pi85, found85 = 0;
                        for (pi85 = 0; pi85 < 16; pi85++)
                            if (s->uring[idx].pers_ids[pi85] ==
                                pers85) found85 = 1;
                        if (!found85) res = -UK_EINVAL;
                    }
                    if (!res && (sqe[1] & 1u) &&
                        !(rwf85 & 8u)) {
                        /* FIXED_FILE: fd 为 fixed 槽 (FD 键
                         * 时同 FD_FIXED 解析, 不重复) */
                        fd85 = ukx_fixed_fd_cve89(k, idx, fd85);
                        if (fd85 < 0) res = -UK_EBADF;
                    }
                    if (res) {
                        post_res84[0] = res; post_fl84[0] = 0;
                        memcpy(&post_ud85[0], sqe + 32, 8);
                        npost84 = 1; have_ud85 = 1;
                    } else {
                        nc85 = ukx_cancel85(k, idx, addr85,
                            fd85, rwf85, len85, cud85);
                        if (nc85 < 0) {
                            post_res84[0] = nc85;
                            post_fl84[0] = 0;
                            memcpy(&post_ud85[0], sqe + 32, 8);
                            npost84 = 1; have_ud85 = 1;
                            res = nc85;
                        } else {
                            for (j85 = 0; j85 < nc85; j85++) {
                                post_ud85[npost84] = cud85[j85];
                                post_res84[npost84] = -125;
                                post_fl84[npost84] = 0;
                                npost84++;
                            }
                            res = nc85 ? 0 : -UK_ENOENT;
                            memcpy(&post_ud85[npost84],
                                   sqe + 32, 8);
                            post_res84[npost84] = res;
                            post_fl84[npost84] = 0;
                            npost84++; have_ud85 = 1;
                        }
                    }
                } else if (sqe[0] == 6 || sqe[0] == 7) {
                    /* syscall_fail phase87: POLL_ADD(6)/
                     * POLL_REMOVE(7) 提交面 — ADD:
                     * ioprio MULTI1/LEVEL8, events=
                     * poll32_events len@24 (0 时 rwf
                     * 兼容面); 就绪即投 res=revents
                     * (multishot F_MORE 且武装常驻),
                     * 未就绪武装无 CQE (表满 -ENOSPC
                     * 终局), 链 res 0 不 sever。
                     * REMOVE: addr=目标 user_data,
                     * ioprio UPDATE_EVENTS2 改 rwf
                     * 事件/UPDATE_USER_DATA4 改 off
                     * user_data (res0 单 CQE, 未找到
                     * -ENOENT); 无 update 位真删武装,
                     * 目标先收 -ECANCELED 本条 res0。
                     * personality/FIXED_FILE 同 exec
                     * 口径。只放行不变。 */
                    int32_t fd87; uint16_t pers87;
                    uint32_t len87, rwf87; uint64_t addr87;
                    uint64_t off87;
                    memcpy(&fd87, sqe + 4, 4);
                    memcpy(&off87, sqe + 8, 8);
                    memcpy(&addr87, sqe + 16, 8);
                    memcpy(&len87, sqe + 24, 4);
                    memcpy(&rwf87, sqe + 28, 4);
                    memcpy(&pers87, sqe + 42, 2);
                    res = 0; npost84 = 0;
                    if ((sqe[1] & ~0x7fu) || (sqe[1] & 32u))
                        res = -UK_EINVAL;
                    else if (sqe[0] == 6 &&
                             (iop84 & ~(uint16_t)9u))
                        res = -UK_EINVAL;
                    else if (sqe[0] == 7 &&
                             (iop84 & ~(uint16_t)6u))
                        res = -UK_EINVAL;
                    else if (pers87) {
                        int pi87, found87 = 0;
                        for (pi87 = 0; pi87 < 16; pi87++)
                            if (s->uring[idx].pers_ids[pi87] ==
                                pers87) found87 = 1;
                        if (!found87) res = -UK_EINVAL;
                    }
                    if (!res && sqe[0] == 6 && (sqe[1] & 1u)) {
                        fd87 = ukx_fixed_fd_cve89(k, idx, fd87);
                        if (fd87 < 0) res = -UK_EBADF;
                    }
                    if (!res && sqe[0] == 6 &&
                        (fd87 < 0 ||
                         fd87 >= (int32_t)UK_NFD ||
                         !k->fds[fd87].used))
                        res = -UK_EBADF;
                    if (res) {
                        post_res84[0] = res; post_fl84[0] = 0;
                        npost84 = 1;
                    } else if (sqe[0] == 7) {
                        int pi87, slot87 = -1;
                        for (pi87 = 0; pi87 < 4; pi87++)
                            if (s->uring[idx].poll87[pi87].used &&
                                s->uring[idx].poll87[pi87]
                                    .user_data == addr87) {
                                slot87 = pi87; break;
                            }
                        if (slot87 < 0) {
                            res = -UK_ENOENT;
                            post_res84[0] = res;
                            post_fl84[0] = 0; npost84 = 1;
                        } else if (iop84 & 6u) {
                            if (iop84 & 2u)
                                s->uring[idx].poll87[slot87]
                                    .events = rwf87;
                            if (iop84 & 4u)
                                s->uring[idx].poll87[slot87]
                                    .user_data = off87;
                            res = 0;
                            post_res84[0] = 0;
                            post_fl84[0] = 0; npost84 = 1;
                        } else {
                            post_ud85[0] = addr87;
                            post_res84[0] = -125;
                            post_fl84[0] = 0;
                            memcpy(&post_ud85[1], sqe + 32, 8);
                            post_res84[1] = 0;
                            post_fl84[1] = 0;
                            npost84 = 2; have_ud85 = 1;
                            s->uring[idx].poll87[slot87]
                                .used = 0;
                            ukx_armed_copy_release100(k,
                                &s->uring[idx]
                                     .poll87[slot87].copy100);
                            res = 0;
                        }
                    } else {
                        uint32_t ev87 = len87 ? len87 : rwf87;
                        uint32_t masked87 = uk_poll_rev(k,
                            &k->fds[fd87], NULL) &
                            (uint16_t)(ev87 | 0x18u);
                        int multi87 = !!(iop84 & 1u);
                        if (masked87) {
                            post_res84[0] = (int32_t)masked87;
                            post_fl84[0] = multi87 ? 2u : 0u;
                            npost84 = 1;
                        }
                        if (!masked87 || multi87) {
                            int pi87, slot87 = -1;
                            for (pi87 = 0; pi87 < 4; pi87++)
                                if (!s->uring[idx]
                                         .poll87[pi87].used) {
                                    slot87 = pi87; break;
                                }
                            if (slot87 < 0) {
                                post_res84[npost84] = -28;
                                post_fl84[npost84] = 0;
                                npost84++;
                                res = -28; /* -ENOSPC */
                            } else {
                                s->uring[idx].poll87[slot87]
                                    .used = 1;
                                s->uring[idx].poll87[slot87]
                                    .fd = fd87;
                                memcpy(&s->uring[idx]
                                           .poll87[slot87]
                                           .user_data,
                                       sqe + 32, 8);
                                s->uring[idx].poll87[slot87]
                                    .events = ev87;
                                s->uring[idx].poll87[slot87]
                                    .multishot = multi87;
                                s->uring[idx].poll87[slot87]
                                    .fd_gen_cve85 =
                                    ukx_fd_stamp_gen_cve86(k,
                                                           fd87);
                                ukx_armed_copy_set100(k,
                                    &s->uring[idx]
                                         .poll87[slot87].copy100,
                                    fd87, s->uring[idx]
                                              .poll87[slot87]
                                              .fd_gen_cve85);
                                res = 0;
                            }
                        }
                    }
                } else if (sqe[0] == 27 && (iop84 & 2u)) {
                    /* syscall_fail phase84: RECV_MULTISHOT
                     * 提交面 — 须 BUFFER_SELECT, 与
                     * FIXED_BUF 互斥, MSG_PEEK 拒 (同数据
                     * 重复消费), ioprio 其余位拒; personality
                     * /FIXED_FILE 解析同 exec 口径。校验失败
                     * 单终局 CQE; 成功 drain, EAGAIN 武装
                     * 入表 (满 -ENOSPC 终局), 链 res 取末
                     * 投递或 0 (武装不 sever 链)。 */
                    int32_t fd84; uint16_t pers84, bgid84;
                    uint32_t len84, rwf84; int armed84 = 0, mi84;
                    memcpy(&fd84, sqe + 4, 4);
                    memcpy(&len84, sqe + 24, 4);
                    memcpy(&rwf84, sqe + 28, 4);
                    memcpy(&pers84, sqe + 42, 2);
                    memcpy(&bgid84, sqe + 40, 2);
                    res = 0; npost84 = 0;
                    if (iop84 & ~(uint16_t)(1u | 2u | 4u))
                        res = -UK_EINVAL;
                    else if (!(sqe[1] & 32u) || (iop84 & 4u) ||
                             (rwf84 & 2u) || (sqe[1] & ~0x7fu))
                        res = -UK_EINVAL;
                    else if (pers84) {
                        int pi84, found84 = 0;
                        for (pi84 = 0; pi84 < 16; pi84++)
                            if (s->uring[idx].pers_ids[pi84] ==
                                pers84) found84 = 1;
                        if (!found84) res = -UK_EINVAL;
                    }
                    if (!res && (sqe[1] & 1u)) {
                        fd84 = ukx_fixed_fd_cve89(k, idx, fd84);
                        if (fd84 < 0) res = -UK_EBADF;
                    }
                    if (res) {
                        post_res84[0] = res; post_fl84[0] = 0;
                        npost84 = 1;
                    } else {
                        npost84 = ukx_ms84_drain(k, idx, fd84,
                            bgid84, rwf84, len84, post_res84,
                            post_fl84, 34, &armed84);
                        res = npost84 ? post_res84[npost84 - 1] : 0;
                        if (armed84) {
                            for (mi84 = 0; mi84 < 4; mi84++)
                                if (!s->uring[idx].ms84[mi84].used)
                                    break;
                            if (mi84 >= 4) {
                                if (npost84 < 34) {
                                    post_res84[npost84] = -28;
                                    post_fl84[npost84] = 0;
                                    npost84++;
                                }
                                res = -28; /* -ENOSPC 武装表满 */
                            } else {
                                s->uring[idx].ms84[mi84].used = 1;
                                s->uring[idx].ms84[mi84].fd = fd84;
                                memcpy(&s->uring[idx].ms84[mi84]
                                       .user_data, sqe + 32, 8);
                                s->uring[idx].ms84[mi84].bgid =
                                    bgid84;
                                s->uring[idx].ms84[mi84].msg_flags =
                                    rwf84;
                                s->uring[idx].ms84[mi84].len_cap =
                                    len84;
                                s->uring[idx].ms84[mi84]
                                    .fd_gen_cve85 =
                                    ukx_fd_stamp_gen_cve86(k,
                                                           fd84);
                                ukx_armed_copy_set100(k,
                                    &s->uring[idx]
                                         .ms84[mi84].copy100,
                                    fd84, s->uring[idx]
                                              .ms84[mi84]
                                              .fd_gen_cve85);
                                s->uring[idx].ms84[mi84]
                                    .is_read105 = 0; /* phase105 */
                                s->uring[idx].ms84[mi84]
                                    .off105 = -1;
                            }
                        }
                    }
                } else if (sqe[0] == 49) {
                    /* syscall_fail phase105: READ_
                     * MULTISHOT(49) 提交面 — 须 BUFFER_
                     * SELECT, addr 须 0, ioprio 须 0,
                     * rwf 已知位 0x1f (syscall_fail
                     * phase112: HIPRI|DSYNC|SYNC|NOWAIT|
                     * APPEND 宿主 preadv2 同形接受, 位外
                     * -EINVAL; 旧面任意非零拒), off=-1
                     * 当前位/>=0 pread 推进, 其余负值
                     * -EINVAL; personality/FIXED_FILE
                     * 解析同 exec 口径, 坏 fd -EBADF 先于
                     * 缓冲判定。成功 drain, 无数据武装
                     * 入 ms84 表 (满 -ENOSPC 终局), 链
                     * res 取末投递或 0。只放行不变。 */
                    int32_t fd105; uint16_t pers105, bgid105;
                    uint32_t len105, rwf105; uint64_t addr105;
                    int64_t off105; int armed105 = 0, mi105;
                    memcpy(&fd105, sqe + 4, 4);
                    memcpy(&off105, sqe + 8, 8);
                    memcpy(&addr105, sqe + 16, 8);
                    memcpy(&len105, sqe + 24, 4);
                    memcpy(&rwf105, sqe + 28, 4);
                    memcpy(&pers105, sqe + 42, 2);
                    memcpy(&bgid105, sqe + 40, 2);
                    res = 0; npost84 = 0;
                    /* syscall_fail phase121: READ_MS
                     * rwf 已知位扩 NOAPPEND 至 0x3f
                     * (旧 0x1f 误拒, 读面无语义接受同
                     * APPEND), APPEND|NOAPPEND 并存
                     * -EINVAL 同 preadv2 宿主面。 */
                    if (iop84 || (rwf105 & ~0x3fu) ||
                        (rwf105 & 0x30u) == 0x30u ||
                        addr105 ||
                        !(sqe[1] & 32u) || (sqe[1] & ~0x7fu) ||
                        off105 < -1)
                        res = -UK_EINVAL;
                    else if (pers105) {
                        int pi105, found105 = 0;
                        for (pi105 = 0; pi105 < 16; pi105++)
                            if (s->uring[idx].pers_ids[pi105] ==
                                pers105) found105 = 1;
                        if (!found105) res = -UK_EINVAL;
                    }
                    if (!res && (sqe[1] & 1u)) {
                        fd105 = ukx_fixed_fd_cve89(k, idx, fd105);
                        if (fd105 < 0) res = -UK_EBADF;
                    }
                    if (!res && (fd105 < 0 ||
                        fd105 >= (int32_t)UK_NFD ||
                        !k->fds[fd105].used))
                        res = -UK_EBADF;
                    if (res) {
                        post_res84[0] = res; post_fl84[0] = 0;
                        npost84 = 1;
                    } else {
                        npost84 = ukx_read105_drain(k, idx,
                            fd105, bgid105, len105, rwf105,
                            &off105,
                            post_res84, post_fl84, 34,
                            &armed105);
                        res = npost84
                            ? post_res84[npost84 - 1] : 0;
                        if (armed105) {
                            for (mi105 = 0; mi105 < 4; mi105++)
                                if (!s->uring[idx]
                                         .ms84[mi105].used)
                                    break;
                            if (mi105 >= 4) {
                                if (npost84 < 34) {
                                    post_res84[npost84] = -28;
                                    post_fl84[npost84] = 0;
                                    npost84++;
                                }
                                res = -28; /* -ENOSPC 武装表满 */
                            } else {
                                s->uring[idx].ms84[mi105]
                                    .used = 1;
                                s->uring[idx].ms84[mi105].fd =
                                    fd105;
                                memcpy(&s->uring[idx]
                                           .ms84[mi105]
                                           .user_data,
                                       sqe + 32, 8);
                                s->uring[idx].ms84[mi105].bgid =
                                    bgid105;
                                s->uring[idx].ms84[mi105]
                                    .msg_flags = rwf105;
                                /* phase112 rw_flags 存面 */
                                s->uring[idx].ms84[mi105]
                                    .len_cap = len105;
                                s->uring[idx].ms84[mi105]
                                    .fd_gen_cve85 =
                                    ukx_fd_stamp_gen_cve86(k,
                                                           fd105);
                                ukx_armed_copy_set100(k,
                                    &s->uring[idx]
                                         .ms84[mi105].copy100,
                                    fd105, s->uring[idx]
                                               .ms84[mi105]
                                               .fd_gen_cve85);
                                s->uring[idx].ms84[mi105]
                                    .is_read105 = 1;
                                s->uring[idx].ms84[mi105]
                                    .off105 = off105;
                            }
                        }
                    }
                } else if (sqe[0] == 30 || sqe[0] == 33) {
                    /* syscall_fail phase89/90: SPLICE/
                     * TEE 提交面 — 先真执: 完成/错误单
                     * CQE 同旧面; 阻塞 (-EAGAIN+
                     * block_req 且无 SPLICE_F_NONBLOCK)
                     * 武装入表无 CQE (表满 -ENOSPC
                     * 终局), 链 res 0 不 sever。旧面
                     * 阻塞 CQE -EAGAIN 且 block_req
                     * 残留使 enter 外层永久重放 (TEE
                     * 源空/目标满同病, phase89 登记)。
                     * SPLICE 显式偏移定位/恢复、TEE
                     * 双份保留随 SQE 快照重执同源。
                     * 只放行不变。 */
                    uk_block_req saved89 = k->block_req;
                    uint32_t rwf89; memcpy(&rwf89, sqe + 28, 4);
                    k->block_req.kind = 0;
                    res = ukx_uring_exec(k, idx, sqe);
                    if (res == -UK_EAGAIN &&
                        k->block_req.kind && !(rwf89 & 2u)) {
                        int si89, slot89 = -1;
                        for (si89 = 0; si89 < 4; si89++)
                            if (!s->uring[idx]
                                     .splice89[si89].used) {
                                slot89 = si89; break;
                            }
                        if (slot89 < 0) {
                            res = -28; /* -ENOSPC 武装表满 */
                            npost84 = -1;
                        } else {
                            memcpy(s->uring[idx]
                                       .splice89[slot89].sqe,
                                   sqe, 64);
                            /* CVE phase88: FIXED_FILE 槽在
                             * 武装时解析为真 fd 并清标志,
                             * 其后 FILES_UPDATE 改槽不重
                             * 定向完成面 (探针钉版); 快照
                             * 表 (wait99 等) 服务时重解析
                             * 槽, 改槽即身份不符终局
                             * -EBADF, 两面均不服务新目标。 */
                            if (sqe[1] & 1u) {
                                int32_t ffd89;
                                memcpy(&ffd89, sqe + 4, 4);
                                ffd89 = ukx_fixed_fd_cve89(
                                    k, idx, ffd89);
                                memcpy(s->uring[idx]
                                           .splice89[slot89]
                                           .sqe + 4, &ffd89, 4);
                                s->uring[idx].splice89[slot89]
                                    .sqe[1] &= (uint8_t)~1u;
                            }
                            /* CVE phase86: 双 fd 身份钉版
                             * (快照 fd@4 已解析固定文件) */
                            ukx_pin_snapshot_cve86(k, idx,
                                s->uring[idx]
                                    .splice89[slot89].sqe,
                                &s->uring[idx]
                                     .splice89[slot89].fd_cve86,
                                &s->uring[idx].splice89[slot89]
                                     .fd_gen_cve86);
                            memcpy(&s->uring[idx]
                                       .splice89[slot89]
                                       .fd2_cve86,
                                   s->uring[idx]
                                       .splice89[slot89].sqe + 44,
                                   4);
                            s->uring[idx].splice89[slot89]
                                .fd2_gen_cve86 =
                                ukx_fd_stamp_gen_cve86(k,
                                    s->uring[idx]
                                        .splice89[slot89]
                                        .fd2_cve86);
                            ukx_armed_copy_set100(k,
                                &s->uring[idx]
                                     .splice89[slot89].copy100,
                                s->uring[idx]
                                    .splice89[slot89].fd_cve86,
                                s->uring[idx]
                                    .splice89[slot89]
                                    .fd_gen_cve86);
                            ukx_armed_copy_set100(k,
                                &s->uring[idx]
                                     .splice89[slot89]
                                     .copy2_100,
                                s->uring[idx]
                                    .splice89[slot89].fd2_cve86,
                                s->uring[idx]
                                    .splice89[slot89]
                                    .fd2_gen_cve86);
                            s->uring[idx].splice89[slot89]
                                .perm_done138 = 0;
                            s->uring[idx].splice89[slot89]
                                .used = 1;
                            res = 0; npost84 = 0;
                        }
                    }
                    k->block_req = saved89;
                } else if (sqe[0] == 50 || sqe[0] == 51 ||
                           sqe[0] == 53) {
                    /* syscall_fail phase96: WAITID/
                     * FUTEX_WAIT 提交面 (phase97 扩
                     * FUTEX_WAITV 同表) — 先真执:
                     * 完成/错误单 CQE; 等待
                     * (-EAGAIN+block_req) 武装入表
                     * 无 CQE (表满 -ENOSPC 终局),
                     * 链 res 0 不 sever。FIXED_FILE/
                     * BUFFER_SELECT/未知 SQE 标志
                     * 响亮 -EINVAL (fd 为 id/0 非
                     * 文件面); futex 武装快照
                     * pad@63 置位标记重执。旧面
                     * 恒 -EINVAL 终局。只放行不变。 */
                    uk_block_req saved96 = k->block_req;
                    if ((sqe[1] & ~0x7fu) || (sqe[1] & 33u)) {
                        res = -UK_EINVAL; npost84 = -1;
                    } else {
                        sqe[63] = 0; /* 初投清重执标记 */
                        sqe[62] = 0; /* phase97 清 wake 标记 */
                        k->block_req.kind = 0;
                        res = ukx_uring_exec(k, idx, sqe);
                        if (res == -UK_EAGAIN &&
                            k->block_req.kind) {
                            int wi96, slot96 = -1;
                            for (wi96 = 0; wi96 < 4; wi96++)
                                if (!s->uring[idx]
                                         .wait96[wi96].used) {
                                    slot96 = wi96; break;
                                }
                            if (slot96 < 0) {
                                res = -28; /* -ENOSPC */
                                npost84 = -1;
                            } else {
                                memcpy(s->uring[idx]
                                           .wait96[slot96].sqe,
                                       sqe, 64);
                                s->uring[idx].wait96[slot96]
                                    .sqe[63] = 1;
                                /* phase106: WAITV move
                                 * 覆盖表武装时清零,
                                 * 槽复用不串旧 move */
                                memset(s->uring[idx]
                                           .wait96[slot96]
                                           .wv_moved106,
                                       0,
                                       sizeof(s->uring[idx]
                                                  .wait96[slot96]
                                                  .wv_moved106));
                                /* phase107: WAITV 条目
                                 * 快照入槽 (exec 已校验
                                 * 数组, 此处只拷贝) */
                                if (sqe[0] == 53) {
                                    uint64_t qa107;
                                    uint32_t ql107, ei107;
                                    memcpy(&qa107, sqe + 16, 8);
                                    memcpy(&ql107, sqe + 24, 4);
                                    if (ql107 > 128)
                                        ql107 = 128;
                                    for (ei107 = 0;
                                         ei107 < ql107;
                                         ei107++) {
                                        const uint8_t *e107 =
                                            k->mem + qa107 +
                                            ei107 * 24;
                                        memcpy(&s->uring[idx]
                                            .wait96[slot96]
                                            .wv_val107[ei107],
                                            e107, 8);
                                        memcpy(&s->uring[idx]
                                            .wait96[slot96]
                                            .wv_addr106[ei107],
                                            e107 + 8, 8);
                                        memcpy(&s->uring[idx]
                                            .wait96[slot96]
                                            .wv_flags107[ei107],
                                            e107 + 16, 4);
                                        /* syscall_fail
                                         * phase149: 条目
                                         * 身份键快照 */
                                        ukx_armed_key149(k,
                                            s->uring[idx]
                                                .wait96[slot96]
                                                .wv_addr106[ei107],
                                            !!(s->uring[idx]
                                                .wait96[slot96]
                                                .wv_flags107[ei107]
                                                & 0x80u),
                                            &s->uring[idx]
                                                .wait96[slot96]
                                                .wv_kf149[ei107],
                                            &s->uring[idx]
                                                .wait96[slot96]
                                                .wv_ka149[ei107],
                                            &s->uring[idx]
                                                .wait96[slot96]
                                                .wv_sh149[ei107]);
                                    }
                                }
                                /* CVE phase86: 仅 WAITID
                                 * P_PIDFD 钉 pidfd 身份,
                                 * 其余 fd 非文件面不钉 */
                                { uint32_t idt96;
                                  memcpy(&idt96, sqe + 24, 4);
                                  if (sqe[0] == 50 &&
                                      idt96 == 3)
                                      ukx_pin_snapshot_cve86(
                                          k, idx, sqe,
                                          &s->uring[idx]
                                               .wait96[slot96]
                                               .fd_cve86,
                                          &s->uring[idx]
                                               .wait96[slot96]
                                               .fd_gen_cve86);
                                  else {
                                      s->uring[idx]
                                          .wait96[slot96]
                                          .fd_cve86 = -2;
                                      s->uring[idx]
                                          .wait96[slot96]
                                          .fd_gen_cve86 = 0;
                                  } }
                                ukx_armed_copy_set100(k,
                                    &s->uring[idx]
                                         .wait96[slot96].copy100,
                                    s->uring[idx]
                                        .wait96[slot96].fd_cve86,
                                    s->uring[idx]
                                        .wait96[slot96]
                                        .fd_gen_cve86);
                                s->uring[idx].wait96[slot96]
                                    .pid148 = uk_tls_pid;
                                /* syscall_fail phase149:
                                 * 单 WAIT 身份键快照
                                 * (WAITID 槽同置无害) */
                                { uint64_t qa149; uint32_t qf149;
                                  memcpy(&qa149, sqe + 16, 8);
                                  memcpy(&qf149, sqe + 28, 4);
                                  ukx_armed_key149(k, qa149,
                                      !!(qf149 & 0x80u),
                                      &s->uring[idx]
                                          .wait96[slot96].kf149,
                                      &s->uring[idx]
                                          .wait96[slot96].ka149,
                                      &s->uring[idx]
                                          .wait96[slot96].sh149); }
                                s->uring[idx].wait96[slot96]
                                    .seq154 = ++k->fwait_seq; /* phase154 */
                                s->uring[idx].wait96[slot96]
                                    .used = 1;
                                res = 0; npost84 = 0;
                            }
                        } else npost84 = -1;
                        k->block_req = saved96;
                    }
                } else if (sqe[0] == 13 || sqe[0] == 59) {
                    /* syscall_fail phase99: ACCEPT/
                     * EPOLL_WAIT 提交面 — 先真执:
                     * 就绪/有连接/错误单 CQE 同旧
                     * 面; 未就绪/无待连接 (-EAGAIN+
                     * block_req) 武装入表无 CQE
                     * (表满 -ENOSPC 终局), 链 res 0
                     * 不 sever。旧面同步序即时
                     * -EAGAIN CQE 不武装 (phase93/
                     * 95 登记)。FIXED_FILE 快照原样
                     * 重执解析, direct descriptor
                     * 槽在完成时占用。只放行不变。 */
                    uk_block_req saved99 = k->block_req;
                    /* phase102: ACCEPT multishot 提交面
                     * — 已有连接成功投 F_MORE 并武装
                     * 常驻 (表满追加 -ENOSPC 终局双
                     * CQE 同 POLL multishot 口径), 无
                     * 待连接武装无 CQE 同 phase99。 */
                    int multi102 = sqe[0] == 13 &&
                        iop84 == 1;
                    k->block_req.kind = 0;
                    res = ukx_uring_exec(k, idx, sqe);
                    if ((res == -UK_EAGAIN &&
                         k->block_req.kind) ||
                        (multi102 && res >= 0)) {
                        int wi99, slot99 = -1;
                        int32_t first102 = res;
                        for (wi99 = 0; wi99 < 4; wi99++)
                            if (!s->uring[idx]
                                     .wait99[wi99].used) {
                                slot99 = wi99; break;
                            }
                        if (slot99 < 0) {
                            if (multi102 && first102 >= 0) {
                                post_res84[0] = first102;
                                post_fl84[0] = 2u;
                                post_res84[1] = -28;
                                post_fl84[1] = 0;
                                npost84 = 2;
                            } else npost84 = -1;
                            res = -28; /* -ENOSPC */
                        } else {
                            memcpy(s->uring[idx]
                                       .wait99[slot99].sqe,
                                   sqe, 64);
                            /* CVE phase86: fd 身份钉版 */
                            ukx_pin_snapshot_cve86(k, idx, sqe,
                                &s->uring[idx]
                                     .wait99[slot99].fd_cve86,
                                &s->uring[idx].wait99[slot99]
                                     .fd_gen_cve86);
                            ukx_armed_copy_set100(k,
                                &s->uring[idx]
                                     .wait99[slot99].copy100,
                                s->uring[idx]
                                    .wait99[slot99].fd_cve86,
                                s->uring[idx]
                                    .wait99[slot99]
                                    .fd_gen_cve86);
                            s->uring[idx].wait99[slot99]
                                .used = 1;
                            if (multi102 && first102 >= 0) {
                                post_res84[0] = first102;
                                post_fl84[0] = 2u; /* F_MORE */
                                npost84 = 1; res = 0;
                            } else {
                                res = 0; npost84 = 0;
                            }
                        }
                    } else npost84 = -1;
                    k->block_req = saved99;
                } else if (sqe[0] == 16) {
                    /* syscall_fail phase100: CONNECT
                     * 提交面 — 先真执: 完成/错误单
                     * CQE 同旧面; 未完成 (-EAGAIN+
                     * block_req) 武装入表无 CQE
                     * (表满 -ENOSPC 终局), 链 res 0
                     * 不 sever。旧面同步序即时
                     * -EAGAIN CQE 不武装 (phase93/
                     * 99 登记)。FIXED_FILE 快照原样
                     * 重执解析。只放行不变。 */
                    uk_block_req saved100 = k->block_req;
                    k->block_req.kind = 0;
                    res = ukx_uring_exec(k, idx, sqe);
                    /* phase101: 非阻塞三形同武装 */
                    if ((res == -UK_EAGAIN ||
                         res == -115 || res == -114) &&
                        k->block_req.kind) {
                        int ci100, slot100 = -1;
                        for (ci100 = 0; ci100 < 4; ci100++)
                            if (!s->uring[idx]
                                     .conn100[ci100].used) {
                                slot100 = ci100; break;
                            }
                        if (slot100 < 0) {
                            res = -28; /* -ENOSPC */
                            npost84 = -1;
                        } else {
                            memcpy(s->uring[idx]
                                       .conn100[slot100].sqe,
                                   sqe, 64);
                            /* CVE phase86: fd 身份钉版 */
                            ukx_pin_snapshot_cve86(k, idx, sqe,
                                &s->uring[idx]
                                     .conn100[slot100].fd_cve86,
                                &s->uring[idx].conn100[slot100]
                                     .fd_gen_cve86);
                            ukx_armed_copy_set100(k,
                                &s->uring[idx]
                                     .conn100[slot100].copy100,
                                s->uring[idx]
                                    .conn100[slot100].fd_cve86,
                                s->uring[idx]
                                    .conn100[slot100]
                                    .fd_gen_cve86);
                            s->uring[idx].conn100[slot100]
                                .used = 1;
                            res = 0; npost84 = 0;
                        }
                    } else npost84 = -1;
                    k->block_req = saved100;
                } else if (sqe[0] == 22 || sqe[0] == 1 ||
                           sqe[0] == 4 || sqe[0] == 18 ||
                           sqe[0] == 28) {
                    /* intercept phase117: READ/READV/
                     * READ_FIXED/OPENAT/OPENAT2 提交面
                     * — 先真执: 完成/DENY/错误单 CQE;
                     * perm 未裁决 (-EAGAIN+kind15) 武装
                     * perm117 无 CQE (表满 -ENOSPC 终
                     * 局), 链 res 0 不 sever。FIXED_FILE
                     * 快照原样重执解析。只放行不变。 */
                    uk_block_req saved117 = k->block_req;
                    k->block_req.kind = 0;
                    res = ukx_uring_exec(k, idx, sqe);
                    if (res == -UK_EAGAIN &&
                        k->block_req.kind == 15) {
                        int pi117, slot117 = -1;
                        for (pi117 = 0; pi117 < 4; pi117++)
                            if (!s->uring[idx]
                                     .perm117[pi117].used) {
                                slot117 = pi117; break;
                            }
                        if (slot117 < 0) {
                            res = -28; /* -ENOSPC */
                            npost84 = -1;
                        } else {
                            memcpy(s->uring[idx]
                                       .perm117[slot117].sqe,
                                   sqe, 64);
                            ukx_pin_snapshot_cve86(k, idx,
                                sqe,
                                &s->uring[idx]
                                     .perm117[slot117]
                                     .fd_cve86,
                                &s->uring[idx]
                                     .perm117[slot117]
                                     .fd_gen_cve86);
                            ukx_armed_copy_set100(k,
                                &s->uring[idx]
                                     .perm117[slot117].copy100,
                                s->uring[idx]
                                    .perm117[slot117].fd_cve86,
                                s->uring[idx]
                                    .perm117[slot117]
                                    .fd_gen_cve86);
                            s->uring[idx].perm117[slot117]
                                .used = 1;
                            res = 0; npost84 = 0;
                        }
                    } else npost84 = -1;
                    k->block_req = saved117;
                } else {
                    res = ukx_uring_exec(k, idx, sqe);
                    /* phase82: SEND_ZC/SENDMSG_ZC 已执行 (含
                     * 通用失败) 结果 CQE 带 F_MORE 且通知
                     * CQE 必随, guest 方可复用缓冲; 链取消/
                     * restrictions 未执行只单 CQE。 */
                    zc82 = (sqe[0] == 47 || sqe[0] == 48);
                    /* intercept phase106: MSG_RING 自环
                     * 目标 CQE 暂存同批投递 (目标先
                     * 本条后), CQE_SKIP_SUCCESS 只跳
                     * 本条不跳目标 (post 循环 msg106
                     * 豁免首条)。只放行不变。 */
                    if (s->uring[idx].msg106_pending) {
                        s->uring[idx].msg106_pending = 0;
                        post_ud85[0] = s->uring[idx].msg106_ud;
                        post_res84[0] =
                            s->uring[idx].msg106_res;
                        post_fl84[0] =
                            s->uring[idx].msg106_flags;
                        memcpy(&post_ud85[1], sqe + 32, 8);
                        post_res84[1] = res;
                        post_fl84[1] = 0;
                        npost84 = 2; have_ud85 = 1;
                        msg106 = 1;
                    }
                }
                ukx_ref78_restore(k, &snap75[i].refs);
            }
            if (link_cancel72) {
                if (!(sqe[1] & 0x0c)) link_cancel72 = 0;
            } else if ((sqe[1] & 4) && !(sqe[1] & 8) &&
                       res < 0)
                link_cancel72 = 1;
            memcpy(&user_data, sqe + 32, 8);
            if (npost84 < 0) { /* phase84: 单发/ZC 投递表 */
                post_res84[0] = res;
                post_fl84[0] = zc82 ? 2u /* F_MORE */
                    : s->uring[idx].last_cqe_flags84;
                npost84 = 1;
                if (zc82) {
                    uint16_t iop82; memcpy(&iop82, sqe + 2, 2);
                    post_fl84[1] = 8u; /* F_NOTIF */
                    /* REPORT_USAGE: 拷贝路径如实 COPIED */
                    post_res84[1] = (iop82 & 8u)
                        ? (int32_t)0x80000000u : 0;
                    npost84 = 2;
                }
            }
            { int post84;
              for (post84 = 0; post84 < npost84; post84++) {
                /* CQE_SKIP_SUCCESS 只跳成功结果 CQE,
                 * phase82 通知 (F_NOTIF) 必投 */
                if ((sqe[1] & 0x40) && post_res84[post84] >= 0 &&
                    !(post_fl84[post84] & 8u) &&
                    !(msg106 && post84 == 0))
                    continue;
                if (ukx_cqe_post84(k, idx, cq_head, &cq_tail,
                        cq_mask, have_ud85 ? post_ud85[post84]
                                           : user_data,
                        post_res84[post84], post_fl84[post84]))
                    return -UK_EFAULT;
              } }
        }
        submitted++;
    }
    { uint32_t j78; /* phase78 */
      for (j78 = 0; j78 < n; j78++)
          ukx_ref78_free(&snap75[j78].refs); }
    free(snap75); /* phase75 */
    }
    ukx_wr32(k, s->uring[idx].sq_ring + 0, sq_head + submitted);
    ukx_wr32(k, s->uring[idx].cq_ring + 4, cq_tail);
    if (submitted && s->uring[idx].eventfd_obj >= 0 &&
        s->uring[idx].eventfd_obj < UK_NEVENTFD &&
        k->eventfds[s->uring[idx].eventfd_obj].used) {
        k->eventfds[s->uring[idx].eventfd_obj].counter += submitted;
        k->eventfds[s->uring[idx].eventfd_obj].gen++;
    }
    /* syscall_fail phase53: GETEVENTS 带 to_submit 提交后
     * CQ 仍 < min_complete 须继续等 (旧面 submitted>0 即
     * 回不等待, 与 Linux 口径分叉)。原 submitted 经
     * block_req.options 入 waiter 快照, sibling 服务唤醒
     * 时累加回传 (uk_sock.inc); leader 无 sibling 宿主
     * 重放面经 __thread 累积 (重放同宿主线程, 服务重派
     * 发不消费)。只放行不变。 */
    { static __thread uint32_t pend_sub; static __thread int pend_idx;
      uint32_t total = submitted;
      if (!uk_sock_waiter_servicing && pend_idx == idx + 1) {
          total += pend_sub; pend_sub = 0; pend_idx = 0;
      }
      if ((flags & 1) && min_complete &&
          (cq_tail - cq_head) < min_complete) {
          int sib = 0, gi;
          /* phase55: 有效 mask 下可投递 pending 即 EINTR */
          { uk_proc *pr55 = uk_cur_proc(k);
            if (pr55) {
                uint64_t eff = have_ext_mask ? ext_mask
                    : *uk_cur_sigmask(k, pr55);
                int sg;
                for (sg = 1; sg <= 64; sg++) {
                    uint64_t bit = 1ull << (sg - 1);
                    { uint64_t *own = uk_own_pending(k, pr55);
                      int in_own = own && (*own & bit); /* lk53 */
                      /* lk56: SIGCONT 仅默认/忽略跳过预扫,
                       * 装 handler pending 同余信号 EINTR
                       * (旧面无条件跳过靠 waiter 重放掩盖)。 */
                      if ((!(pr55->pending & bit) && !in_own) ||
                          (sg == 18 && pr55->handler[sg] <= 1))
                          continue;
                      /* 定向 pending 不打断余线程 */
                      if (!in_own && pr55->pending_target[sg] &&
                          pr55->pending_target[sg] != uk_tls_tid)
                          continue; }
                    if ((eff & bit) && sg != 9 && sg != 19)
                        continue;
                    if (pr55->handler[sg] == 1 &&
                        sg != 9 && sg != 19) continue;
                    if (pr55->handler[sg] == 0 &&
                        uk_sig_default_ignore(sg) &&
                        sg != 9 && sg != 19) continue;
                    /* lk57: 默认停止信号不打断 GETEVENTS
                     * 等待 (同 ppoll/nanosleep 口径, 停止
                     * 后 CONT 恢复等待); 装 handler 照
                     * EINTR。 */
                    if (pr55->handler[sg] == 0 &&
                        uk_sig_is_stop(sg)) continue;
                    /* phase55: EINTR 前装临时面, handler 在
                     * 下一 syscall 入口投递 (frame 面清
                     * active, uc 回原 mask); 恢复面见
                     * svc_thread/waiter 服务 EINTR 例外。 */
                    if (have_ext_mask)
                        uk_poll_mask_install(k, pr55, ext_mask);
                    return -UK_EINTR;
                }
            } }
          /* syscall_fail phase65: min_wait 批窗口统一
           * 口径 (man io_uring_submit_and_wait_min_timeout:
           * 批窗口内凑满 min_complete 立即回; 窗口过后
           * 已有完成即回, 无完成续等 ts 余量; ts 短于
           * min_wait 时只有 min_wait 生效)。判定面:
           * 部分完成 (0<CQ<min) 有效等待 = min_wait
           * (不等满长 ts); 零完成 = max(ts, min_wait),
           * 无 ts (-1) 时 min_wait 本身为界 (旧面无限
           * 等)。宿主重放切片重入时部分完成面把界收
           * 到 min_wait, 已越界即末轮 ETIME, 同真语义
           * "窗口后首个完成即回"。CQ 足够不入等待不
           * 延迟。只放行不变。 */
          if (ext_min_wait_ms > 0) {
              if (cq_tail - cq_head > 0)
                  ext_timeout_ms = ext_min_wait_ms;
              else if (ext_timeout_ms < ext_min_wait_ms)
                  ext_timeout_ms = ext_min_wait_ms;
          }
          /* phase54: EXT_ARG 零超时/到期末轮回 -ETIME */
          if (ext_timeout_ms == 0 || uk_sock_final_timeout)
              return -62; /* -ETIME */
          /* phase55: 等待成立安装临时 mask (重放/服务
           * 重派发 active 幂等不重存原 mask) */
          if (have_ext_mask) {
              uk_proc *pr55 = uk_cur_proc(k);
              if (pr55) uk_poll_mask_install(k, pr55, ext_mask);
          }
          for (gi = 0; gi < UK_NGTHR; gi++)
              if (k->gthr[gi].used && k->gthr[gi].alive &&
                  k->gthr[gi].pid == k->cur_pid &&
                  k->gthr[gi].tid != uk_tls_tid) sib = 1;
          if (!sib && !uk_sock_waiter_servicing) {
              pend_sub = total; pend_idx = idx + 1;
          }
          k->block_req.kind = 9; k->block_req.obj = idx;
          k->block_req.options = total;
          k->block_req.timeout_ms = ext_timeout_ms; /* phase54 */
          return -UK_EAGAIN;
      }
      return (int32_t)total; }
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
    /* syscall_fail phase63: 内核分配等待区 mmap 面:
     * 偏移须与注册回填 mmap_offset 同, len 须覆盖区
     * size, 回同区 guest 地址 (已分配页, 不重复映射);
     * 无内核区/短 len EINVAL。只放行不变。
     * SELinux 可执行机制 phase43: prot 请求真生效 (旧面
     * 无论 PROT_EXEC/RIE 有效 EXEC/RWX 恒回注册 RW 区,
     * maps rw- 且零 file:execute/execmod 记录)。成功点
     * 重设区 prot 为请求有效 prot (RIE 已在 mmap 入口
     * 蕴含), EXEC 束按 anon_inode file 面记 read/write/
     * execute point=mmap (+可写 execmod
     * point=mmap_execmod, 客体 curctx 同 phase42 环面),
     * 不记 execmem; munmap 后同偏移重映射重建区登记
     * (旧面回裸地址无区, 写区 SIGSEGV/maps 无名),
     * 槽满 ENOMEM 不记。失败形不记。只放行。 */
    if (off == 0x20000000u) {
        int mi; uk_mmap_region *m = NULL;
        /* SELinux 可执行机制 phase44: 等待区 mmap 几何真
         * 生效 (销 phase43 边界 addr hint/MAP_FIXED/
         * len>4096 仍回同区不另建 VMA)。旧面 len=8192
         * maps 仍 4096 跨度, hint/FIXED 地址静默忽略恒回
         * 注册区, NOREPLACE 占用/FIXED 未对齐假成功并记
         * file 束。现 vlen 页对齐入区登记 (扩尾占用
         * ENOMEM 不记、缩尾真删), 空闲 hint 采纳搬移
         * (首面内容保留, wait_region 同步 EXT_ARG 消费
         * 面), 占用 hint 忽略回原区, MAP_FIXED 搬移/
         * 替换目标跨度, NOREPLACE 占用 EEXIST、FIXED
         * 未对齐/零址 EINVAL 失败不记。只放行。 */
        uint32_t vlen, cur, target, old_len = 4096;
        int fixed = (flags & 0x100010u) != 0;
        if (!s->uring[idx].wait_region_mmap_off ||
            len < s->uring[idx].wait_region_size)
            return -UK_EINVAL;
        vlen = uk_align_up(len, UK_PG);
        if (vlen < 4096) vlen = 4096;
        if (vlen < len) return -UK_ENOMEM;
        cur = s->uring[idx].wait_region;
        target = cur;
        for (mi = 0; mi < UK_NMAP; mi++)
            if (k->maps[mi].used && k->maps[mi].addr == cur) {
                m = &k->maps[mi]; old_len = m->len; break;
            }
        if (fixed) {
            if (!addr || (addr & (UK_PG - 1)))
                return -UK_EINVAL; /* phase44 */
            target = addr;
            if (flags & 0x100000u) { /* NOREPLACE 占用拒 */
                for (mi = 0; mi < UK_NMAP; mi++) {
                    uk_mmap_region *o = &k->maps[mi];
                    if (o->used && target < o->addr + o->len &&
                        o->addr < target + vlen)
                        return -UK_EEXIST; /* phase44 */
                }
            }
        } else if (addr && !(addr & (UK_PG - 1)) &&
                   addr >= k->brk_cur && addr <= UK_MEM &&
                   vlen <= UK_MEM - addr) {
            int busy = 0; /* phase44: 空闲 hint 采纳 */
            for (mi = 0; mi < UK_NMAP; mi++) {
                uk_mmap_region *o = &k->maps[mi];
                if (o->used && addr < o->addr + o->len &&
                    o->addr < addr + vlen) { busy = 1; break; }
            }
            if (!busy) target = addr;
        }
        if (target != cur) { /* phase44: 搬移/替换 */
            uint8_t *snap; int slot; uint32_t pg;
            if (target < k->brk_cur || target > UK_MEM ||
                vlen > UK_MEM - target)
                return -UK_ENOMEM;
            snap = malloc(4096);
            if (!snap) return -UK_ENOMEM;
            memcpy(snap, k->mem + cur, 4096);
            if (uk_maps_split(k, target) ||
                uk_maps_split(k, target + vlen)) {
                free(snap); return -UK_ENOMEM;
            }
            /* phase47: 落点覆盖他环等待区先脱钩 pin,
             * 本环等待区随搬移不脱钩。 */
            uk_wait_region_cover(k, target, vlen, cur,
                                 s->uring[idx].wait_region_size);
            uk_maps_remove(k, target, vlen);
            if (m && m->used && m->addr == cur) {
                if (uk_maps_split(k, cur) ||
                    uk_maps_split(k, cur + old_len)) {
                    free(snap); return -UK_ENOMEM;
                }
                uk_maps_remove(k, cur, old_len);
            }
            slot = uk_map_slot(k);
            if (slot < 0) { free(snap); return -UK_ENOMEM; }
            m = &k->maps[slot];
            memset(m, 0, sizeof(*m));
            m->used = 1; m->addr = target; m->len = vlen;
            m->file = -1;
            memcpy(k->mem + target, snap, 4096);
            free(snap);
            if (vlen > 4096)
                uk_guest_mem_clear(k->mem + target + 4096,
                                   vlen - 4096);
            if (k->pg_state)
                for (pg = target / UK_PG;
                     pg < (target + vlen) / UK_PG && pg < UK_NPG;
                     pg++)
                    k->pg_state[pg] = 1;
            s->uring[idx].wait_region = target; /* phase44 */
        } else if (!m) { /* phase43: munmap 后重建登记 */
            int slot; uint32_t pg;
            if (vlen > 4096) { /* phase44: 重建扩尾占用拒 */
                for (mi = 0; mi < UK_NMAP; mi++) {
                    uk_mmap_region *o = &k->maps[mi];
                    if (o->used && cur + 4096 < o->addr + o->len &&
                        o->addr < cur + vlen)
                        return -UK_ENOMEM;
                }
                if (cur > UK_MEM || vlen > UK_MEM - cur)
                    return -UK_ENOMEM;
            }
            slot = uk_map_slot(k);
            if (slot < 0) return -UK_ENOMEM;
            m = &k->maps[slot];
            memset(m, 0, sizeof(*m));
            m->used = 1;
            m->addr = cur;
            m->len = vlen; /* phase44 */
            m->file = -1;
            if (k->pg_state)
                for (pg = cur / UK_PG;
                     pg < (cur + vlen) / UK_PG && pg < UK_NPG;
                     pg++)
                    k->pg_state[pg] = 1;
        } else if (vlen != m->len) { /* phase44: 同址扩/缩 */
            uint32_t pg;
            if (vlen > m->len) {
                for (mi = 0; mi < UK_NMAP; mi++) {
                    uk_mmap_region *o = &k->maps[mi];
                    if (o != m && o->used &&
                        cur + m->len < o->addr + o->len &&
                        o->addr < cur + vlen)
                        return -UK_ENOMEM; /* 不记不改 prot */
                }
                if (cur > UK_MEM || vlen > UK_MEM - cur)
                    return -UK_ENOMEM;
                uk_wait_region_cover(k, cur + m->len,
                                     vlen - m->len, cur,
                                     s->uring[idx].wait_region_size);
                uk_guest_mem_clear(k->mem + cur + m->len,
                                   vlen - m->len);
                if (k->pg_state)
                    for (pg = (cur + m->len) / UK_PG;
                         pg < (cur + vlen) / UK_PG && pg < UK_NPG;
                         pg++)
                        k->pg_state[pg] = 1;
            } else {
                uk_wait_region_cover(k, cur + vlen,
                                     m->len - vlen, cur,
                                     s->uring[idx].wait_region_size);
                uk_guest_mem_clear(k->mem + cur + vlen,
                                   m->len - vlen);
                m->len = vlen;
                if (k->pg_state)
                    for (pg = (cur + vlen) / UK_PG;
                         pg < (cur + old_len) / UK_PG && pg < UK_NPG;
                         pg++)
                        if (!uk_region_at(k, pg * UK_PG))
                            k->pg_state[pg] = 2;
            }
            m->len = vlen;
        }
        m->devfile = 1; /* phase43 */
        snprintf(m->image_path, sizeof(m->image_path),
                 "%s", "[io_uring]");
        m->prot = prot;
        k->prot_dirty = 1;
        if (prot & 4u) {
            const char *names[3]; uint32_t nn = 0;
            if (prot & 1u) names[nn++] = "read";
            if (prot & 2u) names[nn++] = "write";
            names[nn++] = "execute";
            (void)uk_hook_named_path(k, k->curctx, "[io_uring]",
                                     "file", names, nn, "mmap");
            if ((prot & 6u) == 6u) {
                static const char *xm[] = { "execmod" };
                (void)uk_hook_named_path(k, k->curctx,
                                         "[io_uring]", "file",
                                         xm, 1, "mmap_execmod");
            }
        }
        /* SELinux 可执行机制 phase47: 脱钩的内核分配区
         * 重映射成功点接回 pin 内容恢复活面 (同址固定
         * 毒内容被 pin 覆写, 此后 guest 写 reg_wait
         * 照常被 EXT_ARG 消费)。 */
        if (s->uring[idx].wait_region_detached) {
            memcpy(k->mem + s->uring[idx].wait_region,
                   s->uring[idx].wait_region_pin,
                   s->uring[idx].wait_region_size);
            s->uring[idx].wait_region_detached = 0;
            s->uring[idx].wait_region_detached_pid = 0;
            s->uring[idx].wait_region_detached_npids = 0; /* phase77 */
            uk_wait_pin_clear78(k, idx); /* phase78 */
        }
        return (int32_t)s->uring[idx].wait_region;
    }
    if (off != 0 && off != 0x8000000u && off != 0x10000000u)
        return -UK_EINVAL;
    /* SELinux 可执行机制 phase42: 环区保文件身份。旧面内层
     * 匿名 mmap 落区 file=-1 无身份, 初 EXEC/RIE 有效 EXEC
     * 误记 process:execmem、后续 mprotect/mremap 同误记、
     * maps 空名; 真内核环 VMA 挂 anon_inode file (vm_ops
     * 名 [io_uring]), security_mmap_file 有 file 评
     * file:execute (+可写 execmod)。内层只留 WRITE 防匿名
     * 面先记 (剥 EXEC 不够: RIE 时内层 READ 再蕴含 EXEC
     * 双记 execmem, 门禁首跑实证), 成功点登记
     * devfile+[io_uring] (同 phase25 转匿名区口径,
     * split/fork 整拷贝继承) 并恢复区全 prot, EXEC 束按
     * file 面记 (客体同环入口钩子 curctx, anon_inode
     * 创建者标签口径; 失败映射不记)。只放行。 */
    r = ukx_inner(k, 222, addr, len, prot & 2u,
                  (flags & ~0xfu) | 0x21, 0xffffffffu, 0);
    if (r < 0) return r;
    { int mi;
      for (mi = 0; mi < UK_NMAP; mi++) {
          uk_mmap_region *m = &k->maps[mi];
          if (!m->used || m->addr != (uint32_t)r) continue;
          m->devfile = 1; /* phase42 */
          snprintf(m->image_path, sizeof(m->image_path),
                   "%s", "[io_uring]");
          m->prot = prot;
          k->prot_dirty = 1;
          break;
      }
      if (prot & 4u) {
          const char *names[3]; uint32_t nn = 0;
          if (prot & 1u) names[nn++] = "read";
          if (prot & 2u) names[nn++] = "write";
          names[nn++] = "execute";
          k->prot_dirty = 1;
          (void)uk_hook_named_path(k, k->curctx, "[io_uring]",
                                   "file", names, nn, "mmap");
          if ((prot & 6u) == 6u) {
              static const char *xm[] = { "execmod" };
              (void)uk_hook_named_path(k, k->curctx, "[io_uring]",
                                       "file", xm, 1,
                                       "mmap_execmod");
          }
      } }
    if (off == 0) s->uring[idx].sq_ring = (uint32_t)r;
    else if (off == 0x8000000u) s->uring[idx].cq_ring = (uint32_t)r;
    else s->uring[idx].sqes = (uint32_t)r;
    /* 初始化环头 (guest liburing 亦会读 mask/entries) */
    if (off == 0) {
        uint32_t cb69 = (24u + s->uring[idx].sq_entries * 4u + 7u)
                        & ~7u;
        ukx_wr32(k, (uint32_t)r + 0, 0);
        ukx_wr32(k, (uint32_t)r + 4, 0);
        ukx_wr32(k, (uint32_t)r + 8, s->uring[idx].sq_entries - 1);
        ukx_wr32(k, (uint32_t)r + 12, s->uring[idx].sq_entries);
        /* syscall_fail phase69: SINGLE_MMAP — 单次 mmap
         * len 覆盖 cq 区 (cq_base+20+cq_entries*16) 时
         * cq_ring 同映射内定位并初始化 cq 头, 无须再
         * mmap cq offset; len 不足不定位 (enter 仍
         * EINVAL, 分开 mmap 旧面可用)。syscall_fail
         * phase70: CQE32 时覆盖长按步长 32 计。只放行。 */
        if (len >= cb69 + 20u + s->uring[idx].cq_entries *
                   ((s->uring[idx].setup_flags & 2048u)
                    ? 32u : 16u)) {
            s->uring[idx].cq_ring = (uint32_t)r + cb69;
            ukx_wr32(k, s->uring[idx].cq_ring + 0, 0);
            ukx_wr32(k, s->uring[idx].cq_ring + 4, 0);
            ukx_wr32(k, s->uring[idx].cq_ring + 8,
                     s->uring[idx].cq_entries - 1);
            ukx_wr32(k, s->uring[idx].cq_ring + 12,
                     s->uring[idx].cq_entries);
            ukx_wr32(k, s->uring[idx].cq_ring + 16, 0);
        }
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
/* CVE phase29: Seccomp_filters 真计数: 本进程适用槽 +
 * 祖先链 nfilt 求和 (同 mode 适用口径, 父 fork 后装的
 * 祖先 filter 对子进程同样适用故同样计数)。strict
 * 无 filter 计数 0 (Linux 同)。 */
static int uk_extra_seccomp_filter_count(uk_kernel *k,
                                         uint32_t pid,
                                         uint32_t tid) {
    uk_extra_state *s = uk_extra(k);
    uint32_t seen[UK_NPROC], ids[1024];
    int depth, i, j, m, n = 0, nids = 0;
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
            /* fork 继承副本与祖先链同 id 只计一次
             * (phase18 安装身份随继承), 否则子进程
             * Seccomp_filters 双算。 */
            for (j = 0; j < s->seccomp_px[i].nfilt; j++) {
                uint32_t id = s->seccomp_px[i].filt[j].id;
                int dup = 0;
                if (id)
                    for (m = 0; m < nids; m++)
                        if (ids[m] == id) dup = 1;
                if (dup) continue;
                if (id && nids < 1024) ids[nids++] = id;
                n++;
            }
        }
        { uk_proc *par = uk_proc_find(k, pid);
          pid = par ? par->ppid : 0; }
    }
    return n;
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
    /* CVE phase34: x86 翻译面以原生 nr/arch/ip/args 评估
     * (标记 svc 9998 登记, 见 ukernel.c); 未映射 x86 号
     * arm 面 9999 私有号亦须评估, 不得跳过 filter。 */
    int x86face = uk_tls_seccomp_x86_valid;
    uint32_t eff_nr = x86face ? uk_tls_seccomp_x86_nr : nr;
    uint32_t eff_arch = x86face ? uk_tls_seccomp_x86_arch
                                : 0xC00000B7u;
    if (nr >= 1000 && !x86face) return 0; /* 私有号不评估 */
    /* CVE phase35: 序列已在评估点 9995 按原生面评过一次,
     * 内部暂存 svc 不再评估 (结构体转换多 svc 不得按
     * arm64 号/arch 二次触发, 亦不得重复 TRAP/ERRNO);
     * handler 内直达标记 direct_pending 重新评估。 */
    if (uk_tls_seccomp_x86_seq_depth > 0 &&
        uk_tls_seccomp_x86_seq_evaluated &&
        !uk_tls_seccomp_x86_direct_pending && nr != 9995)
        return 0;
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
            /* CVE phase26: strict+filter 共存取最严。真内核
             * 模式逐线程互斥 (filter 后装 strict EINVAL,
             * 宿主实测), 安装面已拒; 但继承合并/组+逐线程
             * 槽组合仍可同槽共存, 旧面 strict 分支 else
             * 跳过 filter, strict 放行号 (write) 上的
             * filter ERRNO 被静默丢弃。现两面都评按
             * rank 合并, KILL_PROCESS 同档 strict 胜
             * (SIGKILL 非 SIGSYS)。guest 自限, 只放行。 */
            if (s->seccomp_px[slot].strict) {
                /* CVE phase22 STRICT: 只 read/write/exit/
                 * rt_sigreturn (seccomp(2), exit_group 不在列,
                 * 旧面误放 94); 违规 SIGKILL 杀调用线程,
                 * 单线程全进程 137, 非 SIGSYS/process 档。 */
                /* CVE phase34: strict 允许集按原生 arch
                 * (x86-64 read0/write1/exit60/rt_sigreturn15;
                 * ia32 read3/write4/exit1/rt_sigreturn173) */
                int strict_ok;
                if (eff_arch == 0xC000003Eu)
                    strict_ok = eff_nr == 0 || eff_nr == 1 ||
                        eff_nr == 60 || eff_nr == 15;
                else if (eff_arch == 0x40000003u)
                    strict_ok = eff_nr == 3 || eff_nr == 4 ||
                        eff_nr == 1 || eff_nr == 173;
                else
                    strict_ok = eff_nr == 63 || eff_nr == 64 ||
                        eff_nr == 93 || eff_nr == 139;
                if (!strict_ok) {
                    action = 0x80000000u; act_strict = 1;
                }
            }
            if (s->seccomp_px[slot].nfilt) {
                memset(data, 0, sizeof(data));
                data[0] = eff_nr;
                data[1] = eff_arch;
                /* CVE phase21: args/ip 全 64 位。旧面 hi32 恒零,
                 * 查 arg 高位的 filter 永不触发 (自限绕过);
                 * svc 分发快照 uk_tls_seccomp_args/ip 为准,
                 * 无快照载体 (32 位 reg 模型) 回退 low32。
                 * CVE phase34: x86 面用标记登记的原生
                 * ip/args, 非翻译暂存地址/寄存器。 */
                if (x86face) {
                    data[2] = (uint32_t)uk_tls_seccomp_x86_ip;
                    data[3] = (uint32_t)
                        (uk_tls_seccomp_x86_ip >> 32);
                    for (i = 0; i < 6; i++) {
                        data[4 + i * 2] = (uint32_t)
                            uk_tls_seccomp_x86_args[i];
                        data[5 + i * 2] = (uint32_t)
                            (uk_tls_seccomp_x86_args[i] >> 32);
                    }
                } else if (uk_tls_seccomp_args_valid) {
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
                    /* 多 filter: 取最严 (CVE phase20 优先级表);
                     * phase26 同档不覆盖 strict 标记 */
                    if (ukx_seccomp_rank(act) <
                        ukx_seccomp_rank(action)) {
                        action = act; act_strict = 0;
                    }
                    if (ukx_seccomp_rank(action) == 0 &&
                        act_strict) break;
                }
            }
            /* CVE phase15/20: 与已见祖先取最严, 不提前放行;
             * phase26 KILL_PROCESS 同档 strict 后到亦胜 */
            if (!found ||
                ukx_seccomp_rank(action) < ukx_seccomp_rank(best) ||
                (ukx_seccomp_rank(action) ==
                     ukx_seccomp_rank(best) &&
                 act_strict && !best_strict)) {
                best = action; best_strict = act_strict;
            }
            found = 1;
        }
        if (found && ukx_seccomp_rank(best) == 0 &&
            best_strict) break;
        }
        if (found && ukx_seccomp_rank(best) == 0 &&
            best_strict) break;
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
                    /* CVE phase34: siginfo 原生 nr/arch/ip */
                    p->sig_sys_nr = eff_nr;
                    p->sig_sys_arch = eff_arch;
                    p->sig_sys_call = x86face
                        ? uk_tls_seccomp_x86_ip
                        : uk_tls_seccomp_args_valid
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
/* ---- semop 原子尝试 (入口/waiter 共用) ----
 * SELinux phase84: ops 为入口快照字节 (真内核 copy_from_user
 * 一次入内核数组, waiter 不重读 guest sembuf; 旧面服务面
 * 重读 w->mem, 登记后 sibling 改写 sembuf 被误执行) */
static int32_t ukx_sem_try(uk_kernel *k, int semid, uint32_t nsops,
                           uint32_t pid, const uint8_t *ops) {
    uk_extra_state *s = uk_extra(k); uint32_t i;
    int sim[32]; int adjsim[32]; int can = 1;
    uint8_t adjhave[32]; uint8_t adjneed[32]; /* phase54 表满面 */
    if (semid < 0 || semid >= UK_NSEM || !s->sem[semid].used)
        return -UK_EINVAL;
    if (!nsops || nsops > 32) return -UK_EINVAL;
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
        memcpy(&num, ops + i * 6, 2);
        memcpy(&op, ops + i * 6 + 2, 2);
        memcpy(&fl, ops + i * 6 + 4, 2);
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
        memcpy(&num, ops + i * 6, 2);
        memcpy(&op, ops + i * 6 + 2, 2);
        memcpy(&fl, ops + i * 6 + 4, 2);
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
            if ((access & 1) && !(r->prot & 7)) return 11; /* RB9 phase9 X/W 蕴含 R */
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
        /* SELinux phase75: msgrcv copy-out 零数据标写触
         * (waiter 面按等待方 mm, 入口面当前 mm) */
        if (prot_check == 2 && w && k->mm_owner != w->pid) {
            uk_proc *pr75 = uk_proc_by_pid(k, w->pid);
            if (pr75) uk_pg_touch_direct70(pr75->mm_pg,
                                           pr75->mm_maps,
                                           buf, 8u + n);
        } else
            uk_pg_touch_direct70(k->pg_state, k->maps, buf, 8u + n);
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
        /* SELinux phase75: AIO 事件 copy-out 零条目标写触 */
        if (prot_check == 2 && w && k->mm_owner != w->pid) {
            uk_proc *pr75 = uk_proc_by_pid(k, w->pid);
            if (pr75) uk_pg_touch_direct70(pr75->mm_pg,
                                           pr75->mm_maps,
                                           events + i * 32, 32);
        } else
            uk_pg_touch_direct70(k->pg_state, k->maps,
                                 events + i * 32, 32);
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
        /* SELinux phase85: 阻塞中组被 RMID 唤醒回 EIDRM
         * (宿主口径; 入口面无效 id 仍 EINVAL, semctl RMID
         * 即时服务 waiter 故槽位未及复用)。 */
        uk_extra_state *s85 = uk_extra(k);
        if (w->obj < 0 || w->obj >= UK_NSEM || !s85->sem[w->obj].used) {
            *result = -UKX_EIDRM;
            return 1;
        }
        /* SELinux phase84: waiter 读入口快照 (block_req.iov
         * 随 waiter 复制), 不重读 guest sembuf */
        int32_t r = ukx_sem_try(k, w->obj, w->len, w->pid,
                                (const uint8_t *)w->iov);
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
            /* SELinux phase76: mq waiter copy-out 零数据/prio
             * 按等待方 mm 标写触 (入口面 phase74 已标) */
            uk_waiter_touch76(k, w, w->buf, len);
            if (w->status_addr) {
                uint32_t pr = s->mq[idx].msg[best].prio;
                memcpy(w->mem + w->status_addr, &pr, 4);
                uk_waiter_touch76(k, w, w->status_addr, 4);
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
          /* SELinux phase83: mq send waiter 代读入零源按
           * 等待方 mm 标读触 (旧面裸 memcpy 不标, sibling
           * 阻塞 send 完成源区 mincore/Rss 缺页少计;
           * 入口 copy-in phase69 同口径) */
          uk_waiter_touch76(k, w, w->buf, w->len);
          s->mq[idx].nmsg++; }
        *result = 0;
        return 1;
    }
    return 0;
}
static void uk_extra_on_proc_exit(uk_kernel *k, uint32_t pid) {
    uk_extra_state *s = uk_extra(k); int i;
    ukx_acct_on_exit(k, pid);
    /* INIT25: oom_score_adj 随进程退出清, 防 pid 复用继承
     * 陈旧 adj (px 槽其余字段既有口径不动)。 */
    for (i = 0; i < UK_NPROC; i++)
        if (s->px[i].used && s->px[i].pid == pid) {
            s->px[i].oom_score_adj = 0;
            /* INIT26: loginuid/sessionid 同清防 pid 复用 */
            s->px[i].loginuid = s->px[i].sessionid = 0;
            s->px[i].loginuid_set = 0;
            /* INIT27: io 计数同清防 pid 复用 */
            s->px[i].io_rchar = s->px[i].io_wchar = 0;
            s->px[i].io_syscr = s->px[i].io_syscw = 0;
            s->px[i].io_read_bytes = s->px[i].io_write_bytes = 0;
            /* INIT28: syscall 快照同清防 pid 复用 */
            s->px[i].sc_valid = 0; s->px[i].sc_nr = -1;
            s->px[i].sc_sp = s->px[i].sc_pc = 0;
            /* DIRECT-EXEC-INIT54: sched 面不清 -- zombie 期
             * getscheduler/getparam/getattr 仍回生前
             * policy/prio/uclamp/RESET_ON_FORK/deadline
             * (宿主探针钉版, 推翻 INIT37 退出清理),
             * pid 复用防线在 fork 初始化 (INIT53 子槽
             * 陈旧 nice/ioprio/sched 按父值重置)。
             * affinity 掩码退出清: zombie getaffinity
             * 回空集, setaffinity 后回读新集 (同探针)。 */
            s->px[i].affinity_mask = 0;
        }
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
    /* syscall_fail phase58: 本进程全部注册环槽回收释放
     * ref (exit_group/信号死同经 uk_proc_exit 此面)。 */
    ukx_ringfd_reclaim(k, pid, 0);
    /* CVE phase82: 其它阻塞登记面终止残留 (phase81 缺口6)。
     * fanotify OPEN/ACCESS/EXEC_PERM pending 槽旧面不摘:
     * opener 阻塞中被杀 (SIGKILL/exit_group) 后槽残留,
     * 16 槽耗尽后 perm 核心表满放行, 后续 open 不再
     * 阻塞/投递事件 (裁决面被绕过)。摘本 pid 全部 perm
     * 槽, 并丢弃其未投递排队 perm 事件 (防槽复用后旧
     * 事件投递把 evfd 写进新 opener 槽串判); 他进程
     * pending 与普通事件保留。sem/mq/flock 阻塞走
     * waiter/锁等待边已随 proc exit 摘除, io_uring 武装
     * 随环 ref 回收。只放行不变。 */
    for (i = 0; i < UK_NFAN; i++) {
        int j, w82 = 0;
        int32_t drop106[16 + UK_NFANQ]; int nd106 = 0;
        if (!s->fan[i].used) continue;
        for (j = 0; j < 16; j++)
            if (s->fan[i].perm[j].used &&
                s->fan[i].perm[j].pid == pid) {
                drop106[nd106++] = s->fan[i].perm[j].file;
                s->fan[i].perm[j].used = 0;
            }
        for (j = 0; j < s->fan[i].qlen; j++) {
            int h82 = (s->fan[i].qhead + j) % UK_NFANQ;
            if (s->fan[i].q[h82].perm > 0 &&
                s->fan[i].q[h82].pid == pid) {
                drop106[nd106++] = s->fan[i].q[h82].file;
                continue;
            }
            if (w82 != j)
                s->fan[i].q[(s->fan[i].qhead + w82) % UK_NFANQ] =
                    s->fan[i].q[h82];
            w82++;
        }
        s->fan[i].qlen = w82;
        /* CVE phase106: 摘槽/丢事件后末持有回收 */
        for (j = 0; j < nd106; j++)
            uk_watch_discard106(k, drop106[j]);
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
    switch (f->kind) {
    case UK_FD_INOTIFY: /* SELinux phase92: inotify 写
                     * EBADF (宿主实测坏/好源同, fd 只读面),
                     * timer/signal 等余 extra 写 EINVAL
                     * 不拷源 (default 面)。只放行。 */
        return -UK_EBADF;
    case UK_FD_MQ: /* distro phase143: mq 文件写面 EINVAL
                     * (宿主实测), RDONLY/O_PATH 先 EBADF */
        if ((f->flags & 3u) == 0 || (f->flags & UK_O_PATH))
            return -UK_EBADF;
        return -UK_EINVAL;
    case UK_FD_FANOTIFY: {
        /* intercept phase112: fanotify_response 写面。
         * 记录 8B {s32 fd; u32 response}, response 裁决
         * 位 ALLOW1/DENY2 恰一, 可带 AUDIT0x10/INFO0x20,
         * 其余位/半记录/负 fd EINVAL, 坏缓冲 EFAULT。
         * intercept phase113: fd 命中本组 pending evfd 时
         * 置 verdict (首裁决为准, 重复 response 不改判),
         * 写后服务 sibling waiter 唤醒 opener; 未命中
         * 维持 phase112 合法形回 n (真内核 EINVAL 面
         * 登记偏差, 不破既有门禁口径)。 */
        uint32_t off112; int decided113 = 0;
        uk_extra_state *s113 = uk_extra(k);
        if (!n || (n & 7u)) return -UK_EINVAL;
        if (uk_mem_check(k, buf, n, 1)) return -UK_EFAULT;
        for (off112 = 0; off112 < n; off112 += 8) {
            int32_t rfd; uint32_t rsp;
            memcpy(&rfd, k->mem + buf + off112, 4);
            memcpy(&rsp, k->mem + buf + off112 + 4, 4);
            if (rfd < 0) return -UK_EINVAL;
            if ((rsp & ~0x33u) || (rsp & 3u) == 0 ||
                (rsp & 3u) == 3u) return -UK_EINVAL;
        }
        if (f->obj >= 0 && f->obj < UK_NFAN &&
            s113->fan[f->obj].used)
            for (off112 = 0; off112 < n; off112 += 8) {
                int32_t rfd; uint32_t rsp; int sl113;
                memcpy(&rfd, k->mem + buf + off112, 4);
                memcpy(&rsp, k->mem + buf + off112 + 4, 4);
                for (sl113 = 0; sl113 < 16; sl113++)
                    /* CVE phase90: response 只裁决 evfd 身份
                     * 仍活 (号+gen 与投递钉版一致) 的
                     * pending; evfd 已关/同号复用给无关
                     * 文件时不裁决, pending 由组关闭
                     * outstanding ALLOW 收口。fork 继承
                     * evfd 同 gen 照常裁决。
                     * CVE phase92: 身份是 gen 不是号。dup
                     * evfd 与原号同 gen (同 open file
                     * description, 真内核按 file 指针
                     * 匹配 response), 命名 dup 号照常
                     * 裁决, 关原号后仍可裁决; 命名已关
                     * 原号时该号无存活同 gen 条目 (或已
                     * 复用给异 gen 文件) 仍不裁决。 */
                    if (s113->fan[f->obj].perm[sl113].used &&
                        s113->fan[f->obj].perm[sl113].evgen &&
                        rfd >= 0 && rfd < UK_NFD &&
                        k->fds[rfd].used &&
                        k->fds[rfd].gen ==
                            s113->fan[f->obj].perm[sl113].evgen &&
                        !s113->fan[f->obj].perm[sl113].verdict) {
                        s113->fan[f->obj].perm[sl113].verdict =
                            (rsp & 2u) ? 2 : 1;
                        decided113 = 1;
                    }
            }
        if (decided113) uk_service_waiters(k);
        return (int32_t)n; }
    default:
        return -UK_EINVAL;
    }
}
/* java phase8: extra kind (15-26) read/write 缓冲在
 * 合成 VA 的后备面。语义逐项同 uk_extra_read/
 * uk_extra_write 低址面 (事件消费/游标/裁决不变),
 * 仅落点由 guest 低址改后备指针 back (uk_va_rw4
 * uk_va_xlate3 已验提交段)。只放行, 写/读/删保留。 */
static int32_t uk_extra_rw_back8(uk_kernel *k, uint32_t fd,
                                 uint8_t *back, uint32_t n,
                                 int is_read) {
    uk_extra_state *s = uk_extra(k); uk_fd *f = &k->fds[fd];
    if (!is_read) { /* java phase8 写面: mq/fanotify 同旧面 */
        switch (f->kind) {
        case UK_FD_MQ:
            if ((f->flags & 3u) == 0 || (f->flags & UK_O_PATH))
                return -UK_EBADF;
            return -UK_EINVAL;
        case UK_FD_FANOTIFY: {
            uint32_t off8; int decided8 = 0;
            if (!n || (n & 7u)) return -UK_EINVAL;
            for (off8 = 0; off8 < n; off8 += 8) {
                int32_t rfd; uint32_t rsp;
                memcpy(&rfd, back + off8, 4);
                memcpy(&rsp, back + off8 + 4, 4);
                if (rfd < 0) return -UK_EINVAL;
                if ((rsp & ~0x33u) || (rsp & 3u) == 0 ||
                    (rsp & 3u) == 3u) return -UK_EINVAL;
            }
            if (f->obj >= 0 && f->obj < UK_NFAN &&
                s->fan[f->obj].used)
                for (off8 = 0; off8 < n; off8 += 8) {
                    int32_t rfd; uint32_t rsp; int sl8;
                    memcpy(&rfd, back + off8, 4);
                    memcpy(&rsp, back + off8 + 4, 4);
                    for (sl8 = 0; sl8 < 16; sl8++)
                        if (s->fan[f->obj].perm[sl8].used &&
                            s->fan[f->obj].perm[sl8].evgen &&
                            rfd >= 0 && rfd < UK_NFD &&
                            k->fds[rfd].used &&
                            k->fds[rfd].gen ==
                                s->fan[f->obj].perm[sl8].evgen &&
                            !s->fan[f->obj].perm[sl8].verdict) {
                            s->fan[f->obj].perm[sl8].verdict =
                                (rsp & 2u) ? 2 : 1;
                            decided8 = 1;
                        }
                }
            if (decided8) uk_service_waiters(k);
            return (int32_t)n; }
        default:
            return -UK_EINVAL; /* java phase8 其余写同旧面 */
        }
    }
    switch (f->kind) {
    case UK_FD_TIMERFD: { /* java phase8 timerfd 合成 VA */
        uint64_t c = ukx_timerfd_count(s, f->obj);
        if (n < 8) return -UK_EINVAL;
        if (!c) return -UK_EAGAIN;
        ukx_put64(back, 0, c);
        s->timerfds[f->obj].expirations = 0;
        return 8; }
    case UK_FD_SIGNALFD: { /* java phase8 signalfd 合成 VA */
        uk_proc *p = uk_cur_proc(k); int sig;
        if (n < 128) return -UK_EINVAL;
        if (f->obj < 0 || f->obj >= UK_NSIGNALFD ||
            !s->signalfds[f->obj].used) return -UK_EBADF;
        for (sig = 1; sig <= 64; sig++) {
            uint64_t bit = 1ull << (sig - 1);
            uint64_t *own = uk_own_pending(k, p);
            int in_own = own && (*own & bit);
            int in_proc = (p->pending & bit) &&
                (!p->pending_target[sig] ||
                 p->pending_target[sig] == uk_tls_tid);
            if ((in_proc || in_own) &&
                (s->signalfds[f->obj].mask & bit)) {
                if (in_own) *own &= ~bit;
                else { p->pending &= ~bit;
                       p->pending_target[sig] = 0; }
                memset(back, 0, 128);
                uk_put32(back, 0, (uint32_t)sig);
                uk_put32(back, 8,
                         (uint32_t)p->sig_sender_pid[sig]);
                uk_put32(back, 12,
                         (uint32_t)p->sig_sender_uid[sig]);
                return 128;
            }
        }
        return -UK_EAGAIN; }
    case UK_FD_INOTIFY: { /* java phase8 inotify 合成 VA */
        uint32_t pos = 0;
        if (f->obj < 0 || f->obj >= UK_NINOTIFY ||
            !s->inotify[f->obj].used) return -UK_EBADF;
        ukx_inotify_scan(k, f->obj);
        while (s->inotify[f->obj].qlen) {
            int h = s->inotify[f->obj].qhead;
            uint32_t nl =
                (uint32_t)strlen(s->inotify[f->obj].q[h].name);
            uint32_t reclen = 16 + (nl ? (nl + 1 + 3) & ~3u : 0);
            if (pos + reclen > n) break;
            memset(back + pos, 0, reclen);
            uk_put32(back + pos, 0,
                     (uint32_t)s->inotify[f->obj].q[h].wd);
            uk_put32(back + pos, 4, s->inotify[f->obj].q[h].mask);
            uk_put32(back + pos, 8,
                     s->inotify[f->obj].q[h].cookie);
            uk_put32(back + pos, 12, reclen - 16);
            if (reclen > 16)
                memcpy(back + pos + 16,
                       s->inotify[f->obj].q[h].name, nl + 1);
            pos += reclen;
            s->inotify[f->obj].qhead = (h + 1) % UK_NINOTIFYQ;
            s->inotify[f->obj].qlen--;
        }
        if (!pos) return -UK_EAGAIN;
        return (int32_t)pos; }
    case UK_FD_MQ: { /* java phase8 mq QSIZE 合成 VA */
        char line[96]; int len; uint32_t qbytes = 0, i, got;
        if ((f->flags & 3u) == 1 || (f->flags & UK_O_PATH))
            return -UK_EBADF;
        if (f->obj < 0 || f->obj >= UK_NMQ || !s->mq[f->obj].used)
            return -UK_EBADF;
        for (i = 0; i < s->mq[f->obj].nmsg; i++)
            qbytes += s->mq[f->obj].msg[i].len;
        len = snprintf(line, sizeof(line),
            "QSIZE:%-10u NOTIFY:%-10d SIGNO:%-10d "
            "NOTIFY_PID:%-10u\n", qbytes,
            s->mq[f->obj].notify_sig ? 1 : 0,
            s->mq[f->obj].notify_sig,
            s->mq[f->obj].notify_sig
                ? s->mq[f->obj].notify_pid : 0);
        if (len < 0) return -UK_EIO;
        if (f->off >= (uint32_t)len) return 0;
        got = (uint32_t)len - f->off;
        if (got > n) got = n;
        memcpy(back, line + f->off, got);
        f->off += got;
        uk_fd_off_sync(k, fd);
        return (int32_t)got; }
    case UK_FD_FANOTIFY: { /* java phase8 fanotify 合成 VA */
        uint32_t pos = 0;
        if (f->obj < 0 || f->obj >= UK_NFAN || !s->fan[f->obj].used)
            return -UK_EBADF;
        if (n < 24) return -UK_EINVAL;
        ukx_fan_scan(k, f->obj);
        while (s->fan[f->obj].qlen && pos + 24 <= n) {
            int h = s->fan[f->obj].qhead; uint8_t v[24];
            int evfd = -1;
            memset(v, 0, sizeof(v));
            uk_put32(v, 0, 24);
            v[4] = 3;
            v[6] = 24; v[7] = 0;
            ukx_put64(v, 8, s->fan[f->obj].q[h].mask);
            uk_put32(v, 20, (int32_t)uk_pid_for_viewer(k,
                     uk_cur_proc(k), s->fan[f->obj].q[h].pid));
            if (s->fan[f->obj].q[h].file >= 0 &&
                s->fan[f->obj].q[h].file < (int32_t)UK_NFILE &&
                k->files[s->fan[f->obj].q[h].file].used) {
                evfd = uk_alloc_fd(k);
                if (evfd >= 0) {
                    memset(&k->fds[evfd], 0, sizeof(uk_fd));
                    k->fds[evfd].used = 1;
                    k->fds[evfd].kind = UK_FD_FILE;
                    k->fds[evfd].file =
                        (uint32_t)s->fan[f->obj].q[h].file;
                    k->fds[evfd].flags =
                        s->fan[f->obj].event_flags & 3u;
                    k->fds[evfd].ofd = -1;
                    k->fds[evfd].ctx =
                        k->files[s->fan[f->obj].q[h].file].ctx;
                    k->fds[evfd].gen = ++k->fd_gen_ctr;
                    if (!k->fds[evfd].gen)
                        k->fds[evfd].gen = ++k->fd_gen_ctr;
                }
            }
            uk_put32(v, 16, (uint32_t)evfd);
            if (s->fan[f->obj].q[h].perm > 0 &&
                s->fan[f->obj].q[h].perm <= 16 &&
                s->fan[f->obj].perm[s->fan[f->obj].q[h].perm - 1]
                    .used) {
                s->fan[f->obj].perm[s->fan[f->obj].q[h].perm - 1]
                    .evfd = evfd;
                s->fan[f->obj].perm[s->fan[f->obj].q[h].perm - 1]
                    .evgen = evfd >= 0 ? k->fds[evfd].gen : 0;
            }
            memcpy(back + pos, v, 24);
            pos += 24;
            { int32_t qfile8 = s->fan[f->obj].q[h].file;
              s->fan[f->obj].qhead = (h + 1) % UK_NFANQ;
              s->fan[f->obj].qlen--;
              if (evfd < 0 && qfile8 >= 0 &&
                  qfile8 < (int32_t)UK_NFILE) {
                  uk_fd tmp8;
                  memset(&tmp8, 0, sizeof(tmp8));
                  tmp8.used = 1; tmp8.kind = UK_FD_FILE;
                  tmp8.file = (uint32_t)qfile8;
                  uk_tmpfile_reclaim103(k, &tmp8);
              } }
        }
        if (!pos) return -UK_EAGAIN;
        return (int32_t)pos; }
    case UK_FD_PERF: { /* java phase8 perf 合成 VA */
        uint32_t pos = 0; int64_t now = ukx_mono_ns();
        if (f->obj < 0 || f->obj >= UK_NPERF ||
            !s->perf[f->obj].used) return -UK_EBADF;
        { uint32_t need8 = 8;
          if (s->perf[f->obj].read_format & 1) need8 += 8;
          if (s->perf[f->obj].read_format & 2) need8 += 8;
          if (s->perf[f->obj].read_format & 4) need8 += 8;
          if (n < need8) return -UK_EINVAL; }
        ukx_put64(back, pos, ukx_perf_count(k, f->obj)); pos += 8;
        if (s->perf[f->obj].read_format & 1) {
            int64_t en = s->perf[f->obj].enabled_ns +
                (s->perf[f->obj].disabled ? 0
                                          : now - s->perf[f->obj].base_ns);
            ukx_put64(back, pos, (uint64_t)en); pos += 8;
        }
        if (s->perf[f->obj].read_format & 2) {
            int64_t en = s->perf[f->obj].enabled_ns +
                (s->perf[f->obj].disabled ? 0
                                          : now - s->perf[f->obj].base_ns);
            ukx_put64(back, pos, (uint64_t)en); pos += 8;
        }
        if (s->perf[f->obj].read_format & 4) {
            ukx_put64(back, pos, (uint64_t)(f->obj + 1)); pos += 8;
        }
        return (int32_t)pos; }
    case UK_FD_UFFD: /* java phase8 uffd 无事件同旧面 */
        if (f->flags & 0x800u) return -UK_EAGAIN;
        k->block_req.kind = 9; k->block_req.obj = f->obj;
        k->block_req.timeout_ms = -1;
        return -UK_EAGAIN;
    default:
        return -UK_EINVAL; /* java phase8 pidfd/mount/iouring/bpf/landlock 同旧面 */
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
/* CVE phase83: opener 线程单独消亡 perm 收口 (phase82
 * 缺口6)。phase82 只在 proc exit 摘 perm 槽; 线程单独
 * 退出 (exit93) 或 exec de_thread 杀阻塞 opener 时进程
 * 存活, 槽按 (pid,死 tid) 残留, 16 轮耗尽后 perm 核心
 * 表满放行绕过裁决面, 且 kind15 waiter 残留指向死线程
 * 上下文 (槽摘后服务面会重派发死上下文)。摘匹配 perm
 * 槽 + 其未投递排队 perm 事件 (按组+槽号, 防复用串判)
 * + 匹配 kind15 waiter。pid=0 时只按 tid (tid 全局唯一,
 * 线程退出面); keep_tid!=0 时 pid 内除该 tid 外全摘
 * (exec de_thread 面, 执行线程槽由调用方改标 leader)。
 * 只放行不变。 */
static void uk_fan_perm_reap83(uk_kernel *k, uint32_t pid,
                               uint32_t tid, uint32_t keep_tid) {
    uk_extra_state *s = uk_extra(k); int i, j;
    for (i = 0; i < UK_NFAN; i++) {
        int reaped[16] = {0}, w83 = 0;
        int32_t drop106[16 + UK_NFANQ]; int nd106 = 0;
        if (!s->fan[i].used) continue;
        for (j = 0; j < 16; j++) {
            if (!s->fan[i].perm[j].used) continue;
            if (pid && s->fan[i].perm[j].pid != pid) continue;
            if (tid && s->fan[i].perm[j].tid != tid) continue;
            if (keep_tid && s->fan[i].perm[j].tid == keep_tid)
                continue;
            drop106[nd106++] = s->fan[i].perm[j].file;
            s->fan[i].perm[j].used = 0;
            reaped[j] = 1;
        }
        for (j = 0; j < s->fan[i].qlen; j++) {
            int h83 = (s->fan[i].qhead + j) % UK_NFANQ;
            if (s->fan[i].q[h83].perm > 0 &&
                s->fan[i].q[h83].perm <= 16 &&
                reaped[s->fan[i].q[h83].perm - 1]) {
                drop106[nd106++] = s->fan[i].q[h83].file;
                continue;
            }
            if (w83 != j)
                s->fan[i].q[(s->fan[i].qhead + w83) % UK_NFANQ] =
                    s->fan[i].q[h83];
            w83++;
        }
        s->fan[i].qlen = w83;
        /* CVE phase106: 摘槽/丢事件后末持有回收 */
        for (j = 0; j < nd106; j++)
            uk_watch_discard106(k, drop106[j]);
    }
    for (i = 0; i < UK_NWAIT; i++) {
        uk_waiter *w = &k->waiters[i];
        if (!w->used || w->kind != 15) continue;
        if (pid && w->pid != pid) continue;
        if (tid && w->tid != tid) continue;
        if (keep_tid && w->tid == keep_tid) continue;
        w->used = 0;
    }
}
/* CVE phase84: exec de_thread 其它 kind waiter/fwait 残留
 * (phase83 缺口6)。phase83 只摘 fanotify perm 槽/kind15;
 * 兄弟阻塞 semop/mq/pipe/ppoll/connect 等 waiter 在 exec
 * 成功点不摘: de_thread 已杀兄弟, waiter w->mem 仍指旧
 * mm, 服务面 copy-out 写旧 mm (宿主 UAF 写)、消费新镜像
 * 的 sem/pipe 数据、connect waiter 持 sock ref 泄漏,
 * GETNCNT 在新镜像仍报死线程等待者。exec 成功点本 pid
 * 全部 waiter 必 stale (兄弟已死、执行线程未阻塞), 全摘
 * 并放 connect ref/tty VTIME 队位; fwait 同理摘本 pid
 * 线程条目 (phase81 只摘 proc exit 面, exec 面残留吞
 * FUTEX_WAKE)。线程单独退出同摘本 tid 全部 kind waiter
 * (kind15 已 phase83, 此面补余 kind 防 handler 内 exit93
 * 等形残留)。只放行不变。 */
static void uk_waiter_reap84(uk_kernel *k, uint32_t pid,
                             uint32_t tid) {
    int i;
    for (i = 0; i < UK_NWAIT; i++) {
        uk_waiter *w = &k->waiters[i];
        if (!w->used) continue;
        if (pid && w->pid != pid) continue;
        if (tid && w->tid != tid) continue;
        if (w->kind == 2 && w->obj >= 0 && w->obj < UK_NTTY)
            uk_tty_vtime_done(k, &k->ttys[w->obj], w->tid);
        else if (w->kind == 8 && w->options == 12 &&
                 w->iov[0][0] == 2 && w->iov[0][1] < UK_NTTY)
            uk_tty_vtime_done(k, &k->ttys[w->iov[0][1]], w->tid);
        w->used = 0;
        uk_sock_connect_waiter_ref_drop(k, w);
    }
}
static void uk_extra_on_thread_exit(uk_kernel *k, uint32_t tid) {
    uk_extra_state *s = uk_extra(k); int i, j;
    /* CVE phase83: 本 tid perm 槽/waiter 随线程消亡 */
    if (tid) uk_fan_perm_reap83(k, 0, tid, 0);
    /* CVE phase84: 本 tid 余 kind waiter 随线程消亡 */
    if (tid) uk_waiter_reap84(k, 0, tid);
    /* CVE phase85: 本 tid pend_wake 残留随线程消亡摘除
     * (phase84 登记面; proc exit 已清 pid 面 phase81,
     * 线程单独退出旧面残留占 UK_NWAKE 槽, tid 复用时
     * 陈旧 result 误投新线程阻塞面 x0)。只放行不变。 */
    if (tid) { int w85 = 0;
        for (i = 0; i < k->npw; i++)
            if (k->pend_wake[i].tid != tid)
                k->pend_wake[w85++] = k->pend_wake[i];
        k->npw = w85; }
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
    /* syscall_fail phase58: 本 tid 注册环槽随线程消亡回收
     * 释放 ref, 同进程兄弟/主线程登记不动。 */
    if (tid) ukx_ringfd_reclaim(k, 0, tid);
}
/* exec 成功点清理: rseq 注册随旧 mm 消亡 (新镜像主线程重新
 * 注册, 同 pid/tid 不得撞 EBUSY), POSIX timer 删除; itimer
 * 跨 exec 保留 (Linux 口径, timeout 自 exec 场景靠此)。
 * CVE phase32 de_thread: exec 杀全部其它线程, 执行线程成
 * leader (新镜像 tid==pid)。旧面兄弟 gthr 槽仍 alive
 * (Threads/task 面冒充多线程), 执行线程 seccomp 槽按
 * leader tid 查不到 (worker filter 丢失、leader filter
 * 误施), 且新镜像退出只退执行线程、leader 续跑旧程序。
 * 现成功点 (load 失败不走此面, 线程表不变): 非执行线程
 * 逐线程 seccomp 槽随线程消亡 (组槽 tid=0 保留, TSYNC
 * 栈本就全组适用), 执行线程槽改标 leader tid, 非 leader
 * gthr 槽 alive=0 只剩 leader 一槽。NNP 面 phase31 已同步
 * leader 镜像。guest 自限面, 只放行不变。 */
static void uk_extra_on_exec(uk_kernel *k, uint32_t pid) {
    uk_extra_state *s = uk_extra(k); int i, j;
    uint32_t exec_tid = uk_tls_tid ? uk_tls_tid : pid;
    for (i = 0; i < UK_NSECCOMP_PX; i++) {
        if (!s->seccomp_px[i].used || s->seccomp_px[i].pid != pid ||
            !s->seccomp_px[i].tid ||
            s->seccomp_px[i].tid == exec_tid)
            continue;
        for (j = 0; j < s->seccomp_px[i].nfilt; j++)
            free(s->seccomp_px[i].filt[j].insns);
        memset(&s->seccomp_px[i], 0, sizeof(s->seccomp_px[i]));
    }
    if (exec_tid != pid)
        for (i = 0; i < UK_NSECCOMP_PX; i++)
            if (s->seccomp_px[i].used &&
                s->seccomp_px[i].pid == pid &&
                s->seccomp_px[i].tid == exec_tid)
                s->seccomp_px[i].tid = pid;
    /* syscall_fail phase59: exec de_thread 注册环面
     * (phase58 登记缺口)。兄弟线程被杀其注册槽随线程
     * 消亡回收释放 uring ref (旧面残留泄漏占槽, 且
     * worker exec 时 leader 槽 tid==pid 与改标后执行
     * 线程槽同 offset 双份, 注销一份另一份仍可查);
     * 执行线程成 leader 其槽改标 tid=pid (旧面新镜像
     * 按 leader tid 查不到 worker 登记 EBADF)。先回收
     * 兄弟再改标, 防改标槽被 leader 回收误清。load
     * 失败不走此面, 登记不变。只放行不变。 */
    for (i = 0; i < 256; i++) {
        if (!s->ringfds[i].used || s->ringfds[i].pid != pid ||
            s->ringfds[i].tid == exec_tid)
            continue;
        if (s->ringfds[i].idx >= 0 &&
            s->ringfds[i].idx < UK_NURING &&
            --s->uring[s->ringfds[i].idx].ref <= 0) {
            ukx_reg_clear_all99(k, s->ringfds[i].idx);
            ukx_armed_clear_all100(k, s->ringfds[i].idx);
            s->uring[s->ringfds[i].idx].used = 0;
        } /* CVE phase99 */
        s->ringfds[i].used = 0;
    }
    if (exec_tid != pid)
        for (i = 0; i < 256; i++)
            if (s->ringfds[i].used &&
                s->ringfds[i].pid == pid &&
                s->ringfds[i].tid == exec_tid)
                s->ringfds[i].tid = pid;
    /* CVE phase83: exec de_thread 被杀 opener 的 perm 槽/
     * 排队事件/kind15 waiter 随线程消亡摘除 (旧面残留
     * 耗表满放行 + 死上下文 waiter); 执行线程自身槽改标
     * leader tid (同 seccomp/ringfd 口径, 防新镜像按
     * leader tid 查不到/槽泄漏)。先摘兄弟再改标。 */
    uk_fan_perm_reap83(k, pid, 0, exec_tid);
    if (exec_tid != pid)
        for (i = 0; i < UK_NFAN; i++)
            for (j = 0; j < 16; j++)
                if (s->fan[i].used && s->fan[i].perm[j].used &&
                    s->fan[i].perm[j].pid == pid &&
                    s->fan[i].perm[j].tid == exec_tid)
                    s->fan[i].perm[j].tid = pid;
    /* CVE phase84: exec de_thread 兄弟 waiter/fwait 全摘
     * (本 pid waiter 必 stale, 见 uk_waiter_reap84 注)。 */
    uk_waiter_reap84(k, pid, 0);
    /* CVE phase85: exec 成功点清本 pid pend_wake 残留
     * (phase84 登记面; 兄弟已死、执行线程未阻塞, 本
     * pid 待唤醒全 stale, 残留 drain 入新镜像会把旧
     * result 投给同 tid 新阻塞线程 x0; 他进程保留)。 */
    { int w85 = 0;
      for (i = 0; i < k->npw; i++)
          if (k->pend_wake[i].pid != pid)
              k->pend_wake[w85++] = k->pend_wake[i];
      k->npw = w85; }
    for (i = 0; i < UK_NFWAIT; i++) {
        if (!k->fwait[i].used) continue;
        if (k->fwait[i].tid == pid) {
            k->fwait[i].used = 0; continue;
        }
        for (j = 0; j < UK_NGTHR; j++)
            if (k->gthr[j].used &&
                k->gthr[j].tid == k->fwait[i].tid &&
                k->gthr[j].pid == pid) {
                k->fwait[i].used = 0; break;
            }
    }
    for (i = 0; i < UK_NGTHR; i++)
        if (k->gthr[i].used && k->gthr[i].pid == pid &&
            k->gthr[i].tid != pid)
            k->gthr[i].alive = 0;
    /* CVE phase33: exec 清 robust/clear_child_tid 注册
     * (宿主实测裸内层 get_robust_list head=0, leader/
     * worker exec 同; 兄弟退出处理在旧 mm 成功点
     * uk_de_thread_sibling_exit)。旧面 robust_head 跨
     * exec 残留使新镜像读陈旧 head, clear_addr 残留
     * 使新 leader 退出写 0 到新 mm 陈旧 VA。 */
    for (i = 0; i < UK_NGTHR; i++)
        if (k->gthr[i].used && k->gthr[i].pid == pid) {
            k->gthr[i].robust_head = 0;
            k->gthr[i].robust_off = 0;
            k->gthr[i].clear_addr = 0;
        }
    for (i = 0; i < 512; i++)
        if (s->rseq[i].used && s->rseq[i].pid == pid)
            s->rseq[i].used = 0;
    for (i = 0; i < UK_NTIMER; i++)
        if (s->timers[i].used && s->timers[i].pid == pid)
            s->timers[i].used = 0;
    /* SELinux 可执行机制 phase58: execve 成功换新 mm
     * 清 mlockall 标志与 mlock ranges (mm 属性不跨
     * exec; 旧面全局标志残留使新镜像 mmap 被旧程序
     * MCL_FUTURE 误锁)。load 失败不走此面旧标志保留;
     * 外层 mm 标志由 uk_f_exec.inc 保存/恢复, 父进程
     * FUTURE 不被子 exec 清掉。只放行不变。 */
    s->mlockall_flags = 0;
    memset(s->mlock_ranges, 0, sizeof(s->mlock_ranges));
    { int pi58;
      for (pi58 = 0; pi58 < UK_NPROC; pi58++)
          if (k->procs[pi58].used &&
              k->procs[pi58].pid == pid)
              k->procs[pi58].mlockall58 = 0; }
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
/* linux_kernel phase40: mount API 家族同 mount 口径
 * 收紧: 须 CAP_SYS_ADMIN(21) effective, 非 root 无位
 * 恒拒 (旧 guest phase26 只拒 euid0 清 effective 者);
 * 非 root 经 NEWUSER 造 guest UID0 全 caps 后照常。
 * open_tree 非 clone 只打开路径不经本判定。SELinux
 * 只放行不变。 */
static int uk_mountapi_denied(uk_proc *p) {
    return !uk_has_cap(p, 21);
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
        char guest62[UK_PATH_CAP], raw92[UK_PATH_CAP];
        char guest_orig123[UK_PATH_CAP];
        { int e_ = vm_str(k, a0, raw92, sizeof(raw92));
          if (e_) return e_; }
        /* ark123: incfs 伪文件 xattr 存在面先行 (解析面
         * 不认伪文件恒 ENOENT); 其余照常解析 */
        if (uk_incfs_pseudo_xattr123(k, (uint32_t)-100, raw92,
                                     guest62, sizeof(guest62))) {
            uk_memfs_path(k, guest62, mpath, sizeof(mpath));
            snprintf(guest_orig123, sizeof(guest_orig123),
                     "%s", guest62);
        } else {
            e = ukx_path_guest(k, (uint32_t)-100, a0, mpath,
                               sizeof(mpath), guest62,
                               sizeof(guest62));
            if (e) return e;
            /* intercept phase92: 尾形须目录 (l 形亦跟随),
             * trail-dir 按展开目录路径键。 */
            { char exp92[UK_PATH_CAP]; int e92;
              e92 = uk_trail_dir_check92(k, (uint32_t)-100,
                                         raw92, guest62, 0,
                                         exp92, sizeof(exp92));
              if (e92 < 0) return e92;
              if (e92 == 1)
                  uk_memfs_path(k, exp92, mpath,
                                sizeof(mpath)); }
            snprintf(guest_orig123, sizeof(guest_orig123),
                     "%s", guest62);
            /* ark123: follow 形展开最终链接到目标身份 */
            if (nr == 5 || nr == 8 || nr == 11 || nr == 14) {
                e = uk_xattr_follow123(k, guest62,
                                       sizeof(guest62), mpath,
                                       sizeof(mpath));
                if (e) return e;
            }
        }
        if (uk_file_find(k, mpath) < 0 &&
            !uk_incfs_ctx122(k, mpath) && /* ark122 挂载视图 */
            !uk_incfs_pseudo120(k, guest62, NULL) && /* ark123 伪文件 */
            (!uk_persist_lower_exists(k, mpath) ||
             uk_persist_whiteouted(k, mpath)))
            return -UK_ENOENT; /* guest phase60: 已删 whiteout 不假成功 */
        { int32_t r = ukx_xattr(k, mode, mpath, a1, a2,
                                mode == 3 ? 0 : a3,
                                mode == 0 ? a4 : 0);
          /* intercept phase45: xattr 路径族祖先搜索 x
           * (fd 形 7/10/13/16 不记; 失败不决策)。
           * intercept phase62: 此前只记展开后 mpath 祖先,
           * 私有中间链接原路径与 follow 形最终链接目标
           * 私有祖先零决策; follow 形 (5/8/11/14) 补链接
           * 链+展开+暂存原路径并集, l 形 (6/9/12/15) 只记
           * 链接侧+暂存原路径, 不计目标侧。只放行不变。 */
          if (r >= 0) {
              const char *pt62 = mode == 0 ? "setxattr" :
                  mode == 1 ? "getxattr" :
                  mode == 2 ? "listxattr" : "removexattr";
              if (nr == 6 || nr == 9 || nr == 12 || nr == 15)
                  uk_ancestor_search_hook(k, guest_orig123,
                                          pt62, 0, 0);
              else
                  uk_ancestor_search_hook_link(k, guest_orig123,
                                               NULL, pt62, 0);
          }
          if (r >= 0 && (mode == 0 || mode == 3))
              uk_notify_event(k, mpath, 32); /* guest phase52 */
          return r; } }
    case 7: case 10: case 13: case 16: {
        int mode = nr == 7 ? 0 : nr == 10 ? 1 : nr == 13 ? 2 : 3;
        e = ukx_fd_xattr_path(k, a0, mpath, sizeof(mpath)); /* phase62 */
        if (e) return e;
        /* ark123: incfs 伪文件 fd 形 set/remove EROFS */
        if ((mode == 0 || mode == 3) && a0 < UK_NFD &&
            k->fds[a0].used &&
            k->fds[a0].kind == UK_FD_HOSTFILE &&
            k->fds[a0].obj >= 0 &&
            k->fds[a0].obj < UK_NHOSTF &&
            k->hostfiles[k->fds[a0].obj].used &&
            uk_incfs_pseudo120(
                k, k->hostfiles[k->fds[a0].obj].guest, NULL))
            return -UK_EROFS;
        { int32_t r = ukx_xattr(k, mode, mpath, a1, a2,
                                mode == 3 ? 0 : a3,
                                mode == 0 ? a4 : 0);
          if (r >= 0 && (mode == 0 || mode == 3))
              uk_notify_event(k, mpath, 32); /* guest phase52 */
          return r; } }
    case 463: case 464: case 465: case 466: {
        /* setxattrat/getxattrat(dirfd,path,at_flags,xattr_args*,size)
         * listxattrat(dirfd,path,at_flags,list,size)
         * removexattrat(dirfd,path,at_flags,name) (6.13+)
         * BC3: 旧实现按 (name,value,size) 猜签名, 正确签名下
         * name 读到 args 指针字节/get 回结构大小。xattr_args
         * {const char *name; void *value; u32 size; u32 flags} 24B。 */
        int mode = nr == 463 ? 0 : nr == 464 ? 1 : nr == 465 ? 2 : 3;
        char guest62[UK_PATH_CAP], raw90[UK_PATH_CAP];
        char guest_orig123[UK_PATH_CAP] = "";
        int fd_form;
        if (a2 & ~0x1100u) return -UK_EINVAL; /* NOFOLLOW|EMPTY_PATH */
        /* intercept phase90: AT_EMPTY_PATH 非空路径按路径面,
         * 仅空路径取 dirfd 本体 (同 statx 宿主口径)。 */
        { int e_ = vm_str(k, a1, raw90, sizeof(raw90));
          if (e_) return e_; }
        fd_form = (a2 & 0x1000u) && !raw90[0] && a0 < UK_NFD &&
                  k->fds[a0].used;
        if (fd_form) {
            e = ukx_fd_xattr_path(k, a0, mpath, sizeof(mpath)); /* phase62 */
            if (e) return e;
        } else if (uk_incfs_pseudo_xattr123(k, a0, raw90,
                                            guest62,
                                            sizeof(guest62))) {
            /* ark123: incfs 伪文件 xattr 存在面先行 */
            uk_memfs_path(k, guest62, mpath, sizeof(mpath));
            snprintf(guest_orig123, sizeof(guest_orig123),
                     "%s", guest62);
        } else {
            e = ukx_path_guest(k, a0, a1, mpath, sizeof(mpath),
                               guest62, sizeof(guest62));
            if (e) return e;
            /* intercept phase92: 尾形须目录 (NOFOLLOW 亦
             * 跟随), trail-dir 按展开目录路径键。 */
            { char exp92[UK_PATH_CAP];
              int e92 = uk_trail_dir_check92(k, a0, raw90,
                                             guest62, 0, exp92,
                                             sizeof(exp92));
              if (e92 < 0) return e92;
              if (e92 == 1)
                  uk_memfs_path(k, exp92, mpath, sizeof(mpath)); }
            snprintf(guest_orig123, sizeof(guest_orig123),
                     "%s", guest62);
            /* ark123: 非 NOFOLLOW 展开最终链接到目标身份 */
            if (!(a2 & 0x100u)) {
                e = uk_xattr_follow123(k, guest62,
                                       sizeof(guest62), mpath,
                                       sizeof(mpath));
                if (e) return e;
            }
        }
        if (uk_file_find(k, mpath) < 0 &&
            !uk_incfs_ctx122(k, mpath) && /* ark122 挂载视图 */
            !uk_incfs_pseudo120(k, guest62, NULL) && /* ark123 伪文件 */
            strncmp(mpath, "\001ukhostxattr", 12) && /* phase63 合成键 fd 面 */
            (!uk_persist_lower_exists(k, mpath) ||
             (!fd_form && uk_persist_whiteouted(k, mpath))))
            return -UK_ENOENT; /* BB2 + guest phase60 whiteout */
        if (mode == 2) { /* list: a3=list a4=size */
            int32_t r = ukx_xattr(k, 2, mpath, a3, a4, 0, 0);
            /* intercept phase45: listxattrat 路径形祖先搜索 x */
            /* intercept phase62: 同非 at 面并集口径,
             * NOFOLLOW (0x100) 只记链接侧。 */
            if (r >= 0 && !fd_form) {
                if (a2 & 0x100u)
                    uk_ancestor_search_hook(k, guest_orig123, "listxattrat",
                                            0, 0);
                else
                    uk_ancestor_search_hook_link(k, guest_orig123,
                                                 NULL, "listxattrat", 0);
            }
            return r; }
        if (mode == 3) { /* remove: a3=name */
            int32_t r = ukx_xattr(k, 3, mpath, a3, 0, 0, 0);
            /* intercept phase45: removexattrat 路径形祖先搜索 x */
            /* intercept phase62: 同非 at 面并集口径,
             * NOFOLLOW (0x100) 只记链接侧。 */
            if (r >= 0 && !fd_form) {
                if (a2 & 0x100u)
                    uk_ancestor_search_hook(k, guest_orig123, "removexattrat",
                                            0, 0);
                else
                    uk_ancestor_search_hook_link(k, guest_orig123,
                                                 NULL, "removexattrat", 0);
            }
            if (r >= 0) uk_notify_event(k, mpath, 32);
            return r; }
        { uint8_t v[24]; uint64_t namep, valp; uint32_t vsz, vfl;
          if (a4 < 24) return -UK_EINVAL;
          if (ukx_gread(k, a3, v, 24)) return -UK_EFAULT;
          memcpy(&namep, v, 8); memcpy(&valp, v + 8, 8);
          memcpy(&vsz, v + 16, 4); memcpy(&vfl, v + 20, 4);
          if (namep > UK_MEM || valp > UK_MEM) return -UK_EFAULT;
          { int32_t r = ukx_xattr(k, mode, mpath, (uint32_t)namep,
                                  (uint32_t)valp, vsz, vfl);
            /* intercept phase45: set/getxattrat 路径形祖先搜索 x */
            /* intercept phase62: 同上并集口径。 */
            if (r >= 0 && !fd_form) {
                const char *pt62 = mode == 0 ? "setxattrat" :
                                              "getxattrat";
                if (a2 & 0x100u)
                    uk_ancestor_search_hook(k, guest62, pt62, 0, 0);
                else
                    uk_ancestor_search_hook_link(k, guest_orig123, NULL,
                                                 pt62, 0);
            }
            if (r >= 0 && mode == 0)
                uk_notify_event(k, mpath, 32); /* guest phase52 */
            return r; } } }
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
        char guest57[UK_PATH_CAP], orig95[UK_PATH_CAP];
        if (a0 >= UK_NFD || !k->fds[a0].used ||
            k->fds[a0].kind != UK_FD_INOTIFY) return -UK_EBADF;
        idx = k->fds[a0].obj;
        /* syscall_fail phase119: mask 校验先于路径解析
         * (宿主实测非法 mask+不存在路径回 EINVAL 非
         * ENOENT); 合法位 ALL|UNMOUNT|Q_OVERFLOW|
         * IGNORED|ONLYDIR|DONT_FOLLOW|EXCL_UNLINK|
         * MASK_CREATE|MASK_ADD|ISDIR|ONESHOT, 零 mask
         * EINVAL, 旧面全接受造 watch。 */
        if (!a2 || (a2 & ~0xf700efffu)) return -UK_EINVAL;
        e = ukx_path_guest(k, (uint32_t)-100, a1, mpath,
                           sizeof(mpath), guest57, sizeof(guest57));
        if (e) return e;
        snprintf(orig95, sizeof(orig95), "%s", guest57);
        /* intercept phase95: 尾形须目录 (文件/链接到文件/
         * ENOTDIR、悬空/缺失/ ENOENT、目录/照常按展开
         * 键) + 跟随悬空 ENOENT/ONLYDIR 认展开目标
         * (ukx_watch_target95 单源; IN_DONT_FOLLOW
         * 0x02000000 认链接本体)。旧面尾形/悬空假成功
         * 造 watch。失败不决策, 只放行。 */
        { char raw95[UK_PATH_CAP], exp95[UK_PATH_CAP]; int e95;
          { int e_ = vm_str(k, a1, raw95, sizeof(raw95));
            if (e_) return e_; }
          e95 = uk_trail_dir_check92(k, (uint32_t)-100, raw95,
                                     guest57, 0, exp95,
                                     sizeof(exp95));
          if (e95 < 0) return e95;
          if (e95 == 1) {
              snprintf(guest57, sizeof(guest57), "%s", exp95);
              uk_memfs_path(k, guest57, mpath, sizeof(mpath));
          }
          e95 = ukx_watch_target95(k, guest57,
                                   !!(a2 & 0x02000000u),
                                   !!(a2 & 0x1000000u),
                                   exp95, sizeof(exp95));
          if (e95) return e95;
          snprintf(guest57, sizeof(guest57), "%s", exp95);
          uk_memfs_path(k, guest57, mpath, sizeof(mpath)); }
        fi = uk_file_find(k, mpath);
        /* CVE phase108: watch 是 inode 绑定, add_watch
         * 去重认 ident108 身份 (link_grp/gen) 而非仅
         * 路径 -- 硬链名/跟随链接/rename 后新名对同
         * inode 回已有 wd (宿主实测), 旧面按路径去重
         * 造第二 watch, 事件双投且 rm_watch 一名后另
         * 一名仍活。ident108=0 (下层未钉版) 只认路径。 */
        { uint32_t ident108 = fi >= 0
              ? (k->files[fi].link_grp ? k->files[fi].link_grp
                                       : k->files[fi].gen)
              : 0;
        /* syscall_fail phase119: IN_MASK_CREATE 已有
         * watch 回 EEXIST 不更新 (宿主实测; 路径不存在
         * 先 ENOENT, 故置于路径解析后、决策钩子前)。 */
        if (a2 & 0x10000000u) {
            for (w = 0; w < UK_NWATCH; w++)
                if (s->inotify[idx].watch[w].wd &&
                    (!strcmp(s->inotify[idx].watch[w].path, mpath) ||
                     (ident108 &&
                      s->inotify[idx].watch[w].ident106 == ident108)))
                    return -UK_EEXIST;
        }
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
        /* intercept phase57: lookup 祖先搜索 x 靠 cap 放行
         * 此前零 capability 决策 (SELinux watch 面已有)。
         * 成功面 (已有 watch 更新/新槽可分配) 补链接链+
         * 展开目标+暂存原路径并集 dac_read_search;
         * IN_DONT_FOLLOW 不跟随最终链接只记链接侧;
         * ENOSPC/校验失败不决策。只放行结果不变。 */
        { int avail57 = 0;
          for (w = 0; w < UK_NWATCH; w++)
              if (!s->inotify[idx].watch[w].wd ||
                  !strcmp(s->inotify[idx].watch[w].path, mpath) ||
                  (ident108 &&
                   s->inotify[idx].watch[w].ident106 == ident108))
                  avail57 = 1;
          if (avail57) {
              if (a2 & 0x02000000u) /* intercept phase95 真位 */
                  uk_ancestor_search_hook(k, orig95,
                      "inotify_add_watch", 0, 0);
              else
                  uk_ancestor_search_hook_link(k, orig95, NULL,
                      "inotify_add_watch", 0);
          } }
        for (w = 0; w < UK_NWATCH; w++)
            if (s->inotify[idx].watch[w].wd &&
                (!strcmp(s->inotify[idx].watch[w].path, mpath) ||
                 (ident108 &&
                  s->inotify[idx].watch[w].ident106 == ident108))) {
                /* syscall_fail phase119: IN_MASK_ADD 更新
                 * 为并集, 无此位才替换 (宿主实测旧面恒
                 * 替换丢旧事件位)。 */
                if (a2 & 0x20000000u)
                    s->inotify[idx].watch[w].mask |= a2;
                else
                    s->inotify[idx].watch[w].mask = a2;
                /* CVE phase108: 经别名/新名命中时路径跟
                 * 随最新名 (rename 后未扫描即 add 新名
                 * 不靠 move107 找回), 快照不刷新保待投
                 * 事件差分。 */
                snprintf(s->inotify[idx].watch[w].path,
                         sizeof(s->inotify[idx].watch[w].path),
                         "%s", mpath);
                if (fi >= 0) /* CVE phase106 身份重钉 */
                    s->inotify[idx].watch[w].ident106 = ident108;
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
            s->inotify[idx].watch[w].ident106 = /* CVE106 */
                k->files[fi].link_grp ? k->files[fi].link_grp
                                      : k->files[fi].gen;
        }
        s->inotify[idx].watch[w].is_dir = ukx_path_is_dir(k, mpath);
        if (s->inotify[idx].watch[w].is_dir)
            s->inotify[idx].watch[w].nchild =
                ukx_collect_children(k, mpath,
                    &s->inotify[idx].watch[w].child,
                    &s->inotify[idx].watch[w].child_cap);
        return s->inotify[idx].watch[w].wd; } }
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
    /* DIRECT-EXEC-INIT50 钉版: ioprio 存 px[pid], exec
     * 不重置 (BE/RT/IDLE 三类保留, exec 后可改, 子继承),
     * 门禁 direct_exec_init50_check.py。 */
    case 30: case 31: {
        /* DIRECT-EXEC-INIT43 (宿主探针钉版): which/who/val
         * 按 int 截断; set 先校验 val 再解析 which/who
         * (坏 class + 坏 who 回 EINVAL): class=(val>>13)&7
         * >3 EINVAL, class NONE 且 level(val&0xff) 非零
         * EINVAL (class8 折 NONE), 存值掩 0xffff; guest
         * UID0 RT class 放行。which 1/2/3 外 EINVAL, who
         * 负或不存在三面 ESRCH, who=0 自身/自身组/自身
         * real uid (DIRECT-EXEC-INIT52 宿主探针钉版:
         * euid!=ruid 时 who=0 按 ruid 解析, 显式 euid 值
         * ESRCH, 旧面取 euid 恒 ESRCH 为真缺陷);
         * 组/用户不再近似自身 -- 扫进程表真匹配集
         * (组按 pgid, 用户按 real uid), get 回匹配集有效
         * 值最小者 (未设任务有效 BE4=16388, 进程面未设
         * 回 0), set 写全集。校验全在 SELinux 决策前,
         * 只放行不变。
         * DIRECT-EXEC-INIT53 (宿主探针钉版): zombie 入集
         * 但 io_context 已释 -- 进程面 get 回 0, 组/用户
         * 面有效值按 nice 派生 BE((nice+20)/5) 而非生前
         * 存值, set 对 zombie 回 0 不生效 (组/用户 set
         * 跳过 zombie 写活集); 回收后 ESRCH。 */
        int which = (int32_t)a0, who = (int32_t)a1, i;
        int val = (int32_t)a2 & 0xffff, found = 0, best = 0;
        uk_proc *first = NULL;
        if (nr == 30) {
            int cls = (val >> 13) & 7;
            if (cls > 3 || (cls == 0 && (val & 0xff)))
                return -UK_EINVAL;
        }
        if (which < 1 || which > 3) return -UK_EINVAL;
        if (who < 0) return -UK_ESRCH;
        if (which == 1) {
            uk_proc *tq = who ? uk_pid_param_target(k, p,
                               (uint32_t)who) : p;
            int pi;
            if (!tq) return -UK_ESRCH;
            pi = ukx_px(k, tq->pid);
            if (pi < 0) return -UK_ENOSPC;
            if (nr == 31) return tq->state == 3 ? 0
                                                : s->px[pi].ioprio;
            /* intercept-coverage phase12: security_task_
             * setioprio -> process:setnice 评估目标, 只
             * 放行结果不变; 策略无 setnice 权限面
             * perm-absent 预期。 */
            uk_secore_proc_hook(k, tq, "setnice",
                                "ioprio_set");
            if (tq->state != 3) s->px[pi].ioprio = val;
            return 0;
        }
        for (i = 0; i < UK_NPROC; i++) {
            uk_proc *c = &k->procs[i]; int pi, eff;
            if (!c->used) continue;
            if (which == 2) {
                uint32_t g = who ? (uint32_t)who : p->pgid;
                if (c->pgid != g) continue;
            } else {
                uint32_t u = who ? (uint32_t)who : p->uid; /* INIT52 */
                if (c->uid != u) continue;
            }
            pi = ukx_px(k, c->pid);
            if (pi < 0) return -UK_ENOSPC;
            if (!first) first = c;
            if (c->state == 3) { /* INIT53 zombie 派生面 */
                int lv = (s->px[pi].nice + 20) / 5;
                if (lv < 0) lv = 0;
                if (lv > 7) lv = 7;
                eff = (2 << 13) | lv;
            } else
                eff = s->px[pi].ioprio ? s->px[pi].ioprio
                                        : ((2 << 13) | 4);
            if (!found || eff < best) best = eff;
            found = 1;
        }
        if (!found) return -UK_ESRCH;
        if (nr == 31) return best;
        uk_secore_proc_hook(k, first, "setnice",
                            "ioprio_set");
        for (i = 0; i < UK_NPROC; i++) {
            uk_proc *c = &k->procs[i]; int pi;
            if (!c->used) continue;
            if (which == 2) {
                uint32_t g = who ? (uint32_t)who : p->pgid;
                if (c->pgid != g) continue;
            } else {
                uint32_t u = who ? (uint32_t)who : p->uid; /* INIT52 */
                if (c->uid != u) continue;
            }
            if (c->state == 3) continue; /* INIT53 */
            pi = ukx_px(k, c->pid);
            if (pi >= 0) s->px[pi].ioprio = val;
        }
        return 0; }
    case 33: { /* mknodat(dirfd, path, mode, dev) */
        int32_t fi; uint32_t type = a2 & 0170000u;
        char guest63[UK_PATH_CAP];
        e = ukx_path_guest(k, a0, a1, mpath, sizeof(mpath),
                           guest63, sizeof(guest63));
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
        /* intercept phase84: 盖既有合成节点 EEXIST
         * (guest 原路径判定, 盖住挂载让行) */
        if (uk_synth_stat_exists84(k, guest63, NULL))
            return -UK_EEXIST;
        if (type && type != 0100000u && type != 0040000u &&
            type != 0010000u && type != 0020000u &&
            type != 0060000u && type != 0140000u)
            return -UK_EINVAL;
        /* distro phase74: 父目录须存在 (旧面 /no/x 假成功造
         * 孤儿节点)、下层既有条目 EEXIST (同 symlinkat 面);
         * dev 号真存 rdev (旧面丢弃, stat rdev 恒 0)。 */
        /* guest phase48 父合成面 + phase49 统一判定
         * (lower 非目录父 phase48 登记一并销账) */
        { int pe_ = uk_parent_create_check(k, mpath);
          if (pe_) return pe_; }
        /* intercept phase93: mknod 新名尾形 (既有/ EEXIST、
         * 缺失/ ENOENT 不假建、目录/. EEXIST)。 */
        { char raw93[UK_PATH_CAP];
          int e_ = vm_str(k, a1, raw93, sizeof(raw93));
          if (e_) return e_;
          e_ = uk_trail_create_delete93(k, a0, raw93, guest63,
                                        1, NULL);
          if (e_) return e_; }
        if (!uk_persist_whiteouted(k, mpath) &&
            uk_persist_lower_exists(k, mpath))
            return -UK_EEXIST;
        /* distro phase140: 合成面 mknod 新名同 mkdir
         * errno 面 (guest 原路径判定, 盖住挂载让行)。 */
        if (!uk_synth_covered(k, guest63)) {
            int ce140 = uk_synth_create_errno140(guest63, 1);
            if (ce140) return ce140;
        }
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
        /* intercept phase41: mknodat 父目录 wx 位面此前
         * 零决策 (phase40 登记, 其余创建面已接)。校验
         * 全过成功面评估, FIFO/reg/dir/sock 同判父面
         * (设备节点另叠 mknod 面); EEXIST/EINVAL/
         * ENOENT/ENOTDIR/EROFS 在此之前返回不决策。 */
        uk_parent_dac_hook_mpath(k, mpath, "mknodat");
        /* intercept phase44: 父上祖先搜索 x (mpath 直查,
         * 父 wx 已记不双记父分量) */
        uk_ancestor_search_hook_mpath(k, mpath, "mknodat", 1);
        /* intercept phase63: 私有中间链接原路径祖先此前
         * 展开后消失零决策; 暂存原路径父上祖先补计
         * (父分量同 phase44 口径除外防双记)。 */
        { int n63 = uk_resolve_orig_extra_count(k, guest63, 1);
          while (n63-- > 0)
              uk_cap_hook(k, "dac_read_search", "mknodat"); }
        uk_secore_fscreate_apply(k, fi);
        k->files[fi].mode = (type ? type : 0100000u) |
                            ((a2 & 0777) & ~k->umask_val);
        k->files[fi].rdev = (type == 0020000u || type == 0060000u)
                                ? a3 : 0;
        (void)uk_persist_sync_force(k, fi);
        uk_notify_event(k, mpath, 4); /* guest phase50 DN_CREATE */
        return 0; }
    case 42: /* nfsservctl: 内核已移除, 确定 ENOSYS */
        return -UK_ENOSYS;
    case 45: { /* truncate(path, len) */
        int32_t fi; char raw[UK_PATH_CAP], gpath[UK_PATH_CAP];
        int followed_link = 0; /* intercept phase47 */
        { int e_ = vm_str(k, a0, raw, sizeof(raw)); if (e_) return e_; }
        e = uk_resolve_path(k, (uint32_t)-100, raw, gpath, sizeof(gpath));
        if (e) return e;
        /* intercept phase95: 尾形须目录 (宿主实测文件/
         * 链接到文件/ ENOTDIR、悬空/缺失/ ENOENT、目录/
         * 续既有 EISDIR 面)。旧面文件/真截断成功。
         * 失败不决策, 只放行, 写/读/删保留。 */
        { int e95 = uk_trail_dir_check92(k, (uint32_t)-100,
                                         raw, gpath, 0, NULL, 0);
          if (e95 < 0) return e95; }
        /* guest phase36: /proc/<pid>/fd/N 形真截断目标文件
         * (旧面落 memfs 查找恒 ENOENT, sealed memfd 经
         * 路径形绕过 SHRINK/GROW seal); 符号链接跟随到
         * 目标 (旧面截链接条目本身)。目录 fd EISDIR,
         * pipe/socket/dev 等非普通 fd EINVAL, 坏 fd
         * ENOENT, 均同宿主实测。ro 挂载检查不套 proc
         * 形 (目标文件不在该挂载)。 */
        /* guest phase37: truncate 合成设备路径 EINVAL
         * (宿主实测 /dev/null /dev/zero /dev/ptmx; 旧面
         * 落 memfs ENOENT)。 */
        if (!strcmp(gpath, "/dev/null") || !strcmp(gpath, "/dev/zero") ||
            !strcmp(gpath, "/dev/full") || !strcmp(gpath, "/dev/random") ||
            !strcmp(gpath, "/dev/urandom") || !strcmp(gpath, "/dev/ptmx") ||
            !strcmp(gpath, "/dev/tty") || !strcmp(gpath, "/dev/console") ||
            !strncmp(gpath, "/dev/pts/", 9))
            return -UK_EINVAL;
        { int srcfd; uk_proc *q = uk_proc_fd_parse(k, gpath, &srcfd);
          if (q) {
              uk_fd *tab = uk_proc_fd_tab(k, q);
              if (!tab[srcfd].used) return -UK_ENOENT;
              if (tab[srcfd].kind == UK_FD_DIR) return -UK_EISDIR;
              if (tab[srcfd].kind != UK_FD_FILE) return -UK_EINVAL;
              fi = (int32_t)tab[srcfd].file;
          } else {
              { int re_ = uk_mount_ro_check(k, gpath);
                if (re_) return re_; } /* boot phase5 ro EROFS */
              uk_memfs_path(k, gpath, mpath, sizeof(mpath));
              fi = uk_file_find(k, mpath);
              if (fi < 0) fi = uk_overlay_copyup(k, gpath, mpath);
              if (fi < 0) return -UK_ENOENT;
              if ((k->files[fi].mode & 0170000u) == 0120000u) {
                  char cur[UK_PATH_CAP];
                  int32_t fr = uk_memfs_follow(k, gpath, cur,
                                               sizeof(cur));
                  if (fr == -2) return -UK_ELOOP;
                  if (fr == -3) return -UK_ENAMETOOLONG;
                  if (fr == -4) return -UK_EACCES;
                  followed_link = 1; /* intercept phase47 */
                  if (fr >= 0) fi = fr;
                  else {
                      int sfd2;
                      uk_proc *q2 = uk_proc_fd_parse(k, cur, &sfd2);
                      if (q2) {
                          uk_fd *tab2 = uk_proc_fd_tab(k, q2);
                          if (!tab2[sfd2].used) return -UK_ENOENT;
                          if (tab2[sfd2].kind == UK_FD_DIR)
                              return -UK_EISDIR;
                          if (tab2[sfd2].kind != UK_FD_FILE)
                              return -UK_EINVAL;
                          fi = (int32_t)tab2[sfd2].file;
                      } else {
                          char mp2[UK_PATH_CAP];
                          uk_memfs_path(k, cur, mp2, sizeof(mp2));
                          fi = uk_overlay_copyup(k, cur, mp2);
                          if (fi < 0) return -UK_ENOENT;
                      }
                  }
              }
          } }
        if ((k->files[fi].mode & 0170000u) == 0040000u)
            return -UK_EISDIR;
        /* guest phase37: fifo/char/block/socket 条目
         * truncate EINVAL (宿主实测 fifo; 旧面真截条目)。 */
        if ((k->files[fi].mode & 0170000u) != 0 &&
            (k->files[fi].mode & 0170000u) != 0100000u)
            return -UK_EINVAL;
        /* guest phase9: truncate(path) 须写权限 (DAC 面,
         * SELinux 只放行不变)。此前不判: 他人 0600 文件可被
         * 任意 guest 清空。copy-up 条目 uid 为宿主原始值,
         * 与 phase8 open 写面同口径 (uid 映射面登记)。 */
        { int32_t de = uk_dac_check(k, fi, 2u, 0);
          if (de) return de; }
        /* guest phase36: seal 强制同 ftruncate (phase33):
         * SHRINK 缩/GROW 扩 EPERM, 同长照常, WRITE/
         * FUTURE 不挡 truncate (宿主实测)。 */
        if ((a1 < k->files[fi].len && (k->files[fi].seals & 0x02u)) ||
            (a1 > k->files[fi].len && (k->files[fi].seals & 0x04u)))
            return -UK_EPERM;
        if (a1 > UK_FILE_MAX) return -UK_EINVAL;
        if (uk_file_ensure(&k->files[fi], a1)) return -UK_ENOSPC;
        /* guest phase55: 校验全过后破 lease (WR/RD
         * 均 UNLCK+SIGIO, 即时降级后截断生效) */
        uk_lease_break_truncate(k, fi, -1);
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
        /* intercept phase44: truncate 祖先搜索 x
         * (/proc fd 形祖先为合成面不计); intercept
         * phase47: 跟随最终链接时双面去重并集
         * (此前只记链接侧) */
        if (followed_link)
            uk_ancestor_search_hook_link(k, gpath, NULL,
                                         "truncate", 0);
        else
            uk_ancestor_search_hook(k, gpath, "truncate", 0, 0);
        if (a1 > k->files[fi].len)
            memset(k->files[fi].data + k->files[fi].len, 0,
                   a1 - k->files[fi].len);
        k->files[fi].len = a1;
        uk_killpriv(k, fi); /* guest phase6 */
        uk_file_touch(k, fi, 6);
        (void)uk_persist_sync_idx(k, fi);
        uk_notify_event(k, k->files[fi].path, 2); /* guest phase51 DN_MODIFY */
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
        /* guest phase34: seal 强制 (宿主实测)——punch 在
         * WRITE|FUTURE 下 EPERM; 扩长 (含 KEEP_SIZE 扩
         * 区间) 在 GROW 下 EPERM, 区间内照常。 */
        if ((a1 & 0x2u) && (fl->seals & 0x18u)) return -UK_EPERM;
        if (!(a1 & 0x2u) && end > fl->len && (fl->seals & 0x04u))
            return -UK_EPERM;
        if (a1 & 0x2u) { /* PUNCH_HOLE|KEEP_SIZE: 区间清零 */
            if (!(a1 & 0x1u)) return -UK_EINVAL;
            if (a2 < fl->len) {
                uint32_t z = end < fl->len ? end : fl->len;
                memset(fl->data + a2, 0, z - a2);
            }
            uk_killpriv(k, (int32_t)k->fds[a0].file); /* guest phase6 */
            uk_file_touch(k, (int32_t)k->fds[a0].file, 6);
            (void)uk_persist_sync_idx(k, (int32_t)k->fds[a0].file);
            uk_notify_event(k, fl->path, 2); /* guest phase52 */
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
        uk_notify_event(k, fl->path, 2); /* guest phase52 */
        return 0; }
    case 58: { /* vhangup: 控制终端前台组 SIGHUP+SIGCONT */
        int i;
        /* intercept phase35: vhangup 此前零决策。真内核
         * 须 CAP_SYS_TTY_CONFIG -> capability:
         * sys_tty_config。成功面评估, 统一试走最好
         * 只放行, would-deny 只记 FINDING granted=1
         * 结果不变; class-absent FINDING 为预期。 */
        uk_cap_hook(k, "sys_tty_config", "vhangup");
        /* DIRECT-EXEC-INIT65: 无 CAP_SYS_TTY_CONFIG
         * (26) 回 EPERM (宿主实测, SELinux 只放行与
         * capability 执法分开); 有 ctty 走 hungup 单源
         * (flush/session 清/hungup 状态), 无 ctty 成功
         * 面保留 (intercept phase35)。 */
        if (!uk_has_cap(p, 26)) return -UK_EPERM;
        (void)i;
        if (p->ctty >= 0 && p->ctty < UK_NTTY)
            uk_tty_vhangup65(k, &k->ttys[p->ctty], p->ctty);
        return 0; }
    case 60: case 443: { /* quotactl(cmd,special,id,addr) /
                           * quotactl_fd(fd,cmd,id,addr): 限额真存取,
                           * curspace 由 memfs 属主用量派生; EDQUOT
                           * 强制未建 (登记, 不假装拦截写) */
        uint32_t qcmd = nr == 60 ? a0 : a1;
        uint32_t sub = qcmd >> 8, type = qcmd & 0xff;
        uint32_t id = nr == 60 ? a2 : a2, addr = a3;
        int idx;
        /* intercept phase65: 其余子命令 special 路径此前
         * 连解析都不做 (私有中间链接祖先 dac 零决策, 坏
         * 指针假成功)。非 NULL special 全子命令先解析
         * (坏指针 EFAULT/空路径 ENOENT 不决策), 成功点
         * 各补 dac 并集; NULL special 维持既有模型面
         * (Q_SYNC 全同步/无设备模型) 不记 dac。special
         * 存在性 phase67 起强制, 类型面登记。 */
        char qspecial65[UK_PATH_CAP] = "";
        int qhas65 = 0;
        if (type > 2) return -UK_EINVAL;
        if (nr == 443 && (a0 >= UK_NFD || !k->fds[a0].used))
            return -UK_EBADF;
        if (nr == 60 && a1) {
            e = ukx_path_guest(k, (uint32_t)-100, a1, mpath,
                               sizeof(mpath), qspecial65,
                               sizeof(qspecial65));
            if (e) return e;
            if (!k->mem[a1]) return -UK_ENOENT;
            /* intercept phase67: special 存在性此前不强制
             * (任意不存在路径假成功, phase65 登记边界);
             * 宿主实测不存在 ENOENT 且先于子命令分发。
             * 现须 memfs/lower/目录/合成设备面存在, 不
             * 存在 ENOENT 不决策不置 quota_on。类型面
             * (宿主非块设备 ENOTBLK) 因 guest 块层缺席
             * 维持登记, mknod 块节点/普通文件同模型面。 */
            if (uk_file_find(k, mpath) < 0 &&
                !ukx_path_is_dir(k, mpath) &&
                !uk_persist_lower_exists(k, mpath) &&
                !uk_synth_exists(k, qspecial65))
                return -UK_ENOENT;
            qhas65 = 1;
        }
        switch (sub) {
        case 0x800001: { /* Q_SYNC */
            /* intercept phase27: Q_SYNC 无 CAP 面 (真内核
             * check_quotactl_permission 免特权) 但
             * selinux_quotactl 评 filesystem:quotamod,
             * 此前零决策 -> 自域评估, 只放行结果不变。 */
            const char *pn[1] = { "quotamod" };
            uk_secore_obj_hook(k, "", "filesystem", pn, 1,
                               "quotactl");
            if (qhas65) /* intercept phase65 */
                uk_ancestor_search_hook_link(k, qspecial65,
                                             NULL, "quotactl", 0);
            return 0; }
        case 0x800002: /* Q_QUOTAON: id=format, addr=quota 文件 */
            if (id != 0 && id != 2 && id != 4) return -UK_EINVAL;
            { char qguest65[UK_PATH_CAP];
              if (s->quota_on[type]) return -UK_EBUSY;
              /* intercept phase65: quota 文件 addr 此前坏
               * 指针/不存在仍假成功 (phase63 登记边界);
               * 现须可解析且存在 (memfs/lower 同 inotify
               * 口径), 目录 EISDIR, 失败不决策不置
               * quota_on。quotactl_fd 形同面 (fd 为
               * special, quota 文件仍 addr 路径)。 */
              if (!addr) return -UK_EFAULT;
              e = ukx_path_guest(k, (uint32_t)-100, addr, mpath,
                                 sizeof(mpath), qguest65,
                                 sizeof(qguest65));
              if (e) return e;
              if (!k->mem[addr]) return -UK_ENOENT;
              if (ukx_path_is_dir(k, mpath)) return -UK_EISDIR;
              if (uk_file_find(k, mpath) < 0 &&
                  !uk_persist_lower_exists(k, mpath))
                  return -UK_ENOENT;
              uk_cap_hook(k, "sys_admin", "quotactl"); /* phase14 */
              /* intercept phase63/65: special 与 quota 文件
               * 双路径成功点补链接链+展开+暂存原路径
               * 并集; 双路线先全解析再钩, 同 guest 时
               * 暂存并集一钩计 (不漏不双记)。 */
              if (qhas65)
                uk_ancestor_search_hook_link(k, qspecial65,
                                             NULL, "quotactl", 0);
              if (!qhas65 || strcmp(qguest65, qspecial65))
                uk_ancestor_search_hook_link(k, qguest65,
                                             NULL, "quotactl", 0);
            }
            s->quota_on[type] = 1;
            return 0;
        case 0x800003: /* Q_QUOTAOFF */
            if (!s->quota_on[type]) return -UK_EINVAL;
            uk_cap_hook(k, "sys_admin", "quotactl"); /* phase14 */
            if (qhas65) /* intercept phase65 */
                uk_ancestor_search_hook_link(k, qspecial65,
                                             NULL, "quotactl", 0);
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
            if (qhas65) /* intercept phase65 */
                uk_ancestor_search_hook_link(k, qspecial65,
                                             NULL, "quotactl", 0);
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
            if (qhas65) /* intercept phase65 */
                uk_ancestor_search_hook_link(k, qspecial65,
                                             NULL, "quotactl", 0);
            return vm_write(k, addr, v, 24) ? -UK_EFAULT : 0; }
        case 0x800006: { /* Q_SETINFO */
            uint8_t v[24]; uint32_t valid;
            if (ukx_gread(k, addr, v, 24)) return -UK_EFAULT;
            memcpy(&valid, v + 20, 4);
            uk_cap_hook(k, "sys_admin", "quotactl"); /* phase14 */
            if (valid & 1) s->quota_bgrace = ukx_get64(v, 0);
            if (valid & 2) s->quota_igrace = ukx_get64(v, 8);
            if (valid & 4) memcpy(&s->quota_flags, v + 16, 4);
            if (qhas65) /* intercept phase65 */
                uk_ancestor_search_hook_link(k, qspecial65,
                                             NULL, "quotactl", 0);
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
            if (qhas65) /* intercept phase65 */
                uk_ancestor_search_hook_link(k, qspecial65,
                                             NULL, "quotactl", 0);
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
            if (qhas65) /* intercept phase65 */
                uk_ancestor_search_hook_link(k, qspecial65,
                                             NULL, "quotactl", 0);
            return 0; }
        default:
            /* dual-diff phase4: 未知 quotactl 子命令宿主
             * 实测 ENODEV (0x800001/0x123400 均 -19),
             * 此前 EINVAL 口径差。 */
            return -UK_ENODEV;
        } }
    case 69: case 70:
        if ((int32_t)a3 < -1) return -UK_EINVAL; /* BB3; phase78: -1=当前位 (uring READV/WRITEV off=-1, ukx_preadv 已备) */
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
        /* dual46: splice/tee len0 全形宿主序分发
         * 修正 (phase39 保守让行 + phase45 登记
         * splice len0 坏 flags 分叉: 宿主实测
         * splice len0 无条件回 0, 坏 flags 含 ~0/
         * 坏负 fd/双普通/O_PATH/管道侧坏负 offset/
         * sock/devnull/accmode 错配/同管道均 0;
         * tee len0 坏 flags -EINVAL 先行, 余无
         * 条件回 0, 坏 fd/非管道/O_PATH/同管道
         * 均 0。旧面坏 flags 双 -EINVAL、splice
         * 坏 fd -EBADF/无管道 -EINVAL/管道侧
         * offset -ESPIPE、tee 非管道 -EINVAL。
         * 现 want==0 先回宿主面, env 关亦生效,
         * len>0 面不动; 修正后双 fd 已用语义
         * 一致面由 dual46 hook 让行记账, 未用
         * fd 面回宿主结果不记账)。 */
        if (!want) {
            if (nr == 77 && (a3 & ~0xfu))
                return -UK_EINVAL;
            return 0;
        }
        /* BC4: SPLICE_F_* 仅 MOVE1/NONBLOCK2/MORE4/GIFT8 */
        if ((nr == 76 ? a5 : a3) & ~0xfu) return -UK_EINVAL;
        /* dual45: splice/tee len>0 O_PATH 宿主先行序
         * 分发修正 (phase42/43 保守让行登记的序差:
         * 宿主实测 -EBADF 先于坏/负 offset、管道侧
         * offset 指针 ESPIPE 面、源空、出侧无读者/
         * 满、无管道侧 EINVAL、accmode 错配, 源不
         * 消费; 坏 flags -EINVAL 仍先行在上, len0
         * 回 0 不入。旧面 offset EFAULT/EPIPE/阻塞
         * 先行、pipe->O_PATH 先消费源再写失败。现
         * want>0 且任一已用 fd O_PATH 即 -EBADF,
         * env 关亦生效; 修正后语义一致面由 dual45
         * hook 让行记账)。 */
        if (want &&
            ((a0 < UK_NFD && k->fds[a0].used &&
              (k->fds[a0].flags & UK_O_PATH)) ||
             ((nr == 76 ? a2 : a1) < UK_NFD &&
              k->fds[nr == 76 ? a2 : a1].used &&
              (k->fds[nr == 76 ? a2 : a1].flags &
               UK_O_PATH))))
            return -UK_EBADF;
        /* dual58: splice/tee len>0 设备 kind
         * 面分发修正 (phase57 候选: binder/
         * input/periph/display/gpu/ns/
         * dmaheap/swsync/syncfile, guest
         * flags 低位为忠实 open accmode,
         * syncfile RDWR、ns 只读, ashmem 落
         * FILE 后备不入集; 此类为 ioctl/旧式
         * read-write 面, 无 splice ops 亦无
         * read_iter/write_iter, 任一侧
         * -EINVAL, 已知 accmode 错配先行
         * -EBADF (只写入/只读出/inotify 出/
         * DIR 出), 坏 offset 指针 -EFAULT、
         * 管道侧 offset 指针 -ESPIPE 先行,
         * 负 offset 不先行, 源数据不动。宿主
         * 实测无 iter 字符设备代理 (/dev/full
         * 出侧、/dev/null 入侧、/dev/ptmx 入
         * 侧): pipe->full/null->pipe/ptmx->
         * pipe 与 tee 设备全形 -EINVAL,
         * pipe->full(ro)/null(wo)->pipe/wo->
         * full/full->ro -EBADF, ro->full/
         * full->wo -EINVAL (无管道侧); 安卓
         * 设备节点宿主容器不存在登记不冒充
         * 实测。guest 旧面设备 kind 落穿
         * dual54/55/56/57 入内层读/写环,
         * pipe->设备先消费源入设备写面、设备
         * ->pipe 读设备面, 无管道 accmode
         * 错配撞无管道 -EINVAL 非 -EBADF。现
         * 双 fd 已用且任一侧设备集即按宿主序
         * 纯插入置 dual57 前, env 关亦生效;
         * 修正后语义一致面由 dual58 hook 让
         * 行记账, 坏址/ESPIPE 面回宿主结果不
         * 记账)。 */
        if (want && a0 < UK_NFD && k->fds[a0].used &&
            (nr == 76 ? a2 : a1) < UK_NFD &&
            k->fds[nr == 76 ? a2 : a1].used) {
            uk_fd *fi58 = &k->fds[a0];
            uk_fd *fo58 = &k->fds[nr == 76 ? a2 : a1];
            int dvi58 = fi58->kind == UK_FD_BINDER ||
                fi58->kind == UK_FD_INPUT ||
                fi58->kind == UK_FD_PERIPH ||
                fi58->kind == UK_FD_DISPLAY ||
                fi58->kind == UK_FD_GPU ||
                fi58->kind == UK_FD_NS ||
                fi58->kind == UK_FD_DMAHEAP ||
                fi58->kind == UK_FD_SWSYNC ||
                fi58->kind == UK_FD_SYNCFILE;
            int dvo58 = fo58->kind == UK_FD_BINDER ||
                fo58->kind == UK_FD_INPUT ||
                fo58->kind == UK_FD_PERIPH ||
                fo58->kind == UK_FD_DISPLAY ||
                fo58->kind == UK_FD_GPU ||
                fo58->kind == UK_FD_NS ||
                fo58->kind == UK_FD_DMAHEAP ||
                fo58->kind == UK_FD_SWSYNC ||
                fo58->kind == UK_FD_SYNCFILE;
            int diro58 = fo58->kind == UK_FD_DIR ||
                (fo58->kind == UK_FD_HOSTFILE &&
                 fo58->obj >= 0 && fo58->obj < UK_NHOSTF &&
                 k->hostfiles[fo58->obj].used &&
                 k->hostfiles[fo58->obj].is_dir);
            int kfi58 = dvi58 ||
                fi58->kind == UK_FD_FILE ||
                fi58->kind == UK_FD_PIPE ||
                fi58->kind == UK_FD_PTY_MASTER ||
                fi58->kind == UK_FD_PTY_SLAVE ||
                fi58->kind == UK_FD_HOSTFILE ||
                fi58->kind == UK_FD_DEVNULL ||
                fi58->kind == UK_FD_SOCK ||
                fi58->kind == UK_FD_STDIO;
            int kfo58 = dvo58 ||
                fo58->kind == UK_FD_FILE ||
                fo58->kind == UK_FD_PIPE ||
                fo58->kind == UK_FD_PTY_MASTER ||
                fo58->kind == UK_FD_PTY_SLAVE ||
                fo58->kind == UK_FD_HOSTFILE ||
                fo58->kind == UK_FD_DEVNULL ||
                fo58->kind == UK_FD_SOCK ||
                fo58->kind == UK_FD_STDIO;
            if (dvi58 || dvo58) {
                if (nr == 76 &&
                    ((a1 && uk_mem_check(k, a1, 8, 1)) ||
                     (a3 && uk_mem_check(k, a3, 8, 1))))
                    return -UK_EFAULT;
                if (nr == 76 &&
                    ((a1 && fi58->kind == UK_FD_PIPE) ||
                     (a3 && fo58->kind == UK_FD_PIPE)))
                    return -UK_ESPIPE;
                if ((kfi58 && (fi58->flags & 3) == 1) ||
                    (kfo58 && !((fo58->flags & 3) == 1 ||
                                (fo58->flags & 3) == 2)) ||
                    fo58->kind == UK_FD_INOTIFY || diro58)
                    return -UK_EBADF;
                return -UK_EINVAL;
            }
        }
        /* dual57: splice/tee len>0 其余异类
         * kind 面 + DIR+异类组合分发修正
         * (phase56 候选: mountapi/io_uring/
         * fanotify/perf/bpf/userfaultfd/
         * landlock, guest flags 低位为创建
         * flags 非 accmode; 宿主实测 landlock/
         * fsopen accmode O_RDWR 无 splice ops
         * 任一侧 -EINVAL、已知 accmode 错配
         * 先行 -EBADF, fanotify/perf/bpf/
         * userfaultfd/io_uring 宿主容器创建
         * 被挡 EPERM/EACCES 登记不冒充实测;
         * DIR 入异类出 -EINVAL (inotify 出
         * -EBADF)、异类入 DIR 出 -EBADF, 坏
         * offset 指针 -EFAULT、管道侧 offset
         * 指针 -ESPIPE 先行, 负 offset 不先
         * 行, 源数据不动。guest 旧面 dual54
         * 把异类出 flags 低位 0 当 accmode
         * 回 -EBADF (宿主 -EINVAL), 纯 set57
         * kind 落内层读/写先消费源。现双 fd
         * 已用且任一侧 set57 集、或 DIR 与
         * anon 集组合即按宿主序纯插入置
         * dual54 前, env 关亦生效; 修正后语
         * 义一致面由 dual57 hook 让行记账,
         * 坏址/ESPIPE 面回宿主结果不记账;
         * 设备 kind 维持登记)。 */
        if (want && a0 < UK_NFD && k->fds[a0].used &&
            (nr == 76 ? a2 : a1) < UK_NFD &&
            k->fds[nr == 76 ? a2 : a1].used) {
            uk_fd *fi57 = &k->fds[a0];
            uk_fd *fo57 = &k->fds[nr == 76 ? a2 : a1];
            int diri57 = fi57->kind == UK_FD_DIR ||
                (fi57->kind == UK_FD_HOSTFILE &&
                 fi57->obj >= 0 && fi57->obj < UK_NHOSTF &&
                 k->hostfiles[fi57->obj].used &&
                 k->hostfiles[fi57->obj].is_dir);
            int diro57 = fo57->kind == UK_FD_DIR ||
                (fo57->kind == UK_FD_HOSTFILE &&
                 fo57->obj >= 0 && fo57->obj < UK_NHOSTF &&
                 k->hostfiles[fo57->obj].used &&
                 k->hostfiles[fo57->obj].is_dir);
            int ani57 = fi57->kind == UK_FD_EPOLL ||
                fi57->kind == UK_FD_EVENTFD ||
                fi57->kind == UK_FD_INOTIFY ||
                fi57->kind == UK_FD_SIGNALFD ||
                fi57->kind == UK_FD_TIMERFD ||
                fi57->kind == UK_FD_MQ ||
                fi57->kind == UK_FD_PIDFD;
            int ano57 = fo57->kind == UK_FD_EPOLL ||
                fo57->kind == UK_FD_EVENTFD ||
                fo57->kind == UK_FD_INOTIFY ||
                fo57->kind == UK_FD_SIGNALFD ||
                fo57->kind == UK_FD_TIMERFD ||
                fo57->kind == UK_FD_MQ ||
                fo57->kind == UK_FD_PIDFD;
            int hti57 = fi57->kind == UK_FD_MOUNTAPI ||
                fi57->kind == UK_FD_IOURING ||
                fi57->kind == UK_FD_FANOTIFY ||
                fi57->kind == UK_FD_PERF ||
                fi57->kind == UK_FD_BPF ||
                fi57->kind == UK_FD_UFFD ||
                fi57->kind == UK_FD_LANDLOCK;
            int hto57 = fo57->kind == UK_FD_MOUNTAPI ||
                fo57->kind == UK_FD_IOURING ||
                fo57->kind == UK_FD_FANOTIFY ||
                fo57->kind == UK_FD_PERF ||
                fo57->kind == UK_FD_BPF ||
                fo57->kind == UK_FD_UFFD ||
                fo57->kind == UK_FD_LANDLOCK;
            int kfi57 = fi57->kind == UK_FD_FILE ||
                fi57->kind == UK_FD_PIPE ||
                fi57->kind == UK_FD_PTY_MASTER ||
                fi57->kind == UK_FD_PTY_SLAVE ||
                fi57->kind == UK_FD_HOSTFILE ||
                fi57->kind == UK_FD_DEVNULL ||
                fi57->kind == UK_FD_SOCK ||
                fi57->kind == UK_FD_STDIO;
            int kfo57 = fo57->kind == UK_FD_FILE ||
                fo57->kind == UK_FD_PIPE ||
                fo57->kind == UK_FD_PTY_MASTER ||
                fo57->kind == UK_FD_PTY_SLAVE ||
                fo57->kind == UK_FD_HOSTFILE ||
                fo57->kind == UK_FD_DEVNULL ||
                fo57->kind == UK_FD_SOCK ||
                fo57->kind == UK_FD_STDIO;
            if (hti57 || hto57 ||
                ((diri57 || diro57) && (ani57 || ano57))) {
                if (nr == 76 &&
                    ((a1 && uk_mem_check(k, a1, 8, 1)) ||
                     (a3 && uk_mem_check(k, a3, 8, 1))))
                    return -UK_EFAULT;
                if (nr == 76 &&
                    ((a1 && fi57->kind == UK_FD_PIPE) ||
                     (a3 && fo57->kind == UK_FD_PIPE)))
                    return -UK_ESPIPE;
                if ((kfi57 && (fi57->flags & 3) == 1) ||
                    (kfo57 && !((fo57->flags & 3) == 1 ||
                                (fo57->flags & 3) == 2)) ||
                    fo57->kind == UK_FD_INOTIFY || diro57)
                    return -UK_EBADF;
                return -UK_EINVAL;
            }
        }
        /* dual54: splice/tee len>0 DIR 面分发修正
         * (phase53 sendfile O_PATH/DIR 姊妹面,
         * O_PATH 已 dual45、len0 已 dual46: 宿主
         * 实测坏 flags -EINVAL 先行在上, 坏 fd
         * -EBADF, 坏 offset 指针 -EFAULT, 管道侧
         * offset 指针 -ESPIPE, 出侧 accmode 不可
         * 写 -EBADF (DIR 出/管道读端出/只读出,
         * 先于负 offset), DIR 入侧入可写出侧
         * -EINVAL (管道/socket/append/文件, 非
         * -EISDIR), 数据不动。guest 旧面无 DIR
         * 预检: splice DIR 入落内层 read
         * -EISDIR, splice/tee DIR 出撞无管道/
         * 非管道 -EINVAL。现双 fd 已用且任一
         * DIR 即按宿主序纯插入, env 关亦生效;
         * 修正后语义一致面由 dual54 hook 让行
         * 记账, 坏址/ESPIPE 面回宿主结果不记账)。 */
        if (want && a0 < UK_NFD && k->fds[a0].used &&
            (nr == 76 ? a2 : a1) < UK_NFD &&
            k->fds[nr == 76 ? a2 : a1].used) {
            uk_fd *fi54 = &k->fds[a0];
            uk_fd *fo54 = &k->fds[nr == 76 ? a2 : a1];
            int diri54 = fi54->kind == UK_FD_DIR ||
                (fi54->kind == UK_FD_HOSTFILE &&
                 fi54->obj >= 0 && fi54->obj < UK_NHOSTF &&
                 k->hostfiles[fi54->obj].used &&
                 k->hostfiles[fi54->obj].is_dir);
            int diro54 = fo54->kind == UK_FD_DIR ||
                (fo54->kind == UK_FD_HOSTFILE &&
                 fo54->obj >= 0 && fo54->obj < UK_NHOSTF &&
                 k->hostfiles[fo54->obj].used &&
                 k->hostfiles[fo54->obj].is_dir);
            if (diri54 || diro54) {
                if (nr == 76 &&
                    ((a1 && uk_mem_check(k, a1, 8, 1)) ||
                     (a3 && uk_mem_check(k, a3, 8, 1))))
                    return -UK_EFAULT;
                if (nr == 76 &&
                    ((a1 && fi54->kind == UK_FD_PIPE) ||
                     (a3 && fo54->kind == UK_FD_PIPE)))
                    return -UK_ESPIPE;
                if (!((fo54->flags & 3) == 1 ||
                      (fo54->flags & 3) == 2))
                    return -UK_EBADF;
                if (diri54) return -UK_EINVAL;
                return -UK_EBADF; /* DIR 出侧 */
            }
        }
        /* dual55: splice/tee len>0 accmode 错配
         * 非 DIR 面分发修正 (phase54 DIR 姊妹面,
         * O_PATH 已 dual45、len0 已 dual46、DIR
         * 已 dual54: 宿主实测入侧只写或出侧只读
         * -EBADF, 先于无管道/tee 非管道
         * -EINVAL、负 offset、append 出/dev-full/
         * dev-null -EINVAL 面、源空、出管道无
         * 读者; 坏 flags -EINVAL 先行在上, 坏
         * offset 指针 -EFAULT、管道侧 offset
         * 指针 -ESPIPE 先行, 源数据不动。guest
         * 旧面无管道/tee 非管道错配撞 -EINVAL,
         * pipe->只读先消费源再内层写 -EBADF,
         * 空 pipe->只读阻塞/EAGAIN, 只写入撞出
         * 管道无读者/满先行。现双 fd 已用、
         * accmode 忠实 kind (file/pipe/pty/
         * hostfile/devnull/sock/stdio) 且错配即
         * 按宿主序纯插入, env 关亦生效; 修正后
         * 语义一致面由 dual55 hook 让行记账,
         * 坏址/ESPIPE 面回宿主结果不记账)。 */
        if (want && a0 < UK_NFD && k->fds[a0].used &&
            (nr == 76 ? a2 : a1) < UK_NFD &&
            k->fds[nr == 76 ? a2 : a1].used) {
            uk_fd *fi55 = &k->fds[a0];
            uk_fd *fo55 = &k->fds[nr == 76 ? a2 : a1];
            int kfi55 = fi55->kind == UK_FD_FILE ||
                fi55->kind == UK_FD_PIPE ||
                fi55->kind == UK_FD_PTY_MASTER ||
                fi55->kind == UK_FD_PTY_SLAVE ||
                fi55->kind == UK_FD_HOSTFILE ||
                fi55->kind == UK_FD_DEVNULL ||
                fi55->kind == UK_FD_SOCK ||
                fi55->kind == UK_FD_STDIO;
            int kfo55 = fo55->kind == UK_FD_FILE ||
                fo55->kind == UK_FD_PIPE ||
                fo55->kind == UK_FD_PTY_MASTER ||
                fo55->kind == UK_FD_PTY_SLAVE ||
                fo55->kind == UK_FD_HOSTFILE ||
                fo55->kind == UK_FD_DEVNULL ||
                fo55->kind == UK_FD_SOCK ||
                fo55->kind == UK_FD_STDIO;
            if (kfi55 && kfo55 &&
                ((fi55->flags & 3) == 1 ||
                 !((fo55->flags & 3) == 1 ||
                   (fo55->flags & 3) == 2))) {
                if (nr == 76 &&
                    ((a1 && uk_mem_check(k, a1, 8, 1)) ||
                     (a3 && uk_mem_check(k, a3, 8, 1))))
                    return -UK_EFAULT;
                if (nr == 76 &&
                    ((a1 && fi55->kind == UK_FD_PIPE) ||
                     (a3 && fo55->kind == UK_FD_PIPE)))
                    return -UK_ESPIPE;
                return -UK_EBADF;
            }
        }
        /* dual56: splice/tee len>0 异类 anon kind
         * 面分发修正 (phase55 候选: epoll/
         * eventfd/inotify/signalfd/timerfd/mq/
         * pidfd, guest flags 低位为创建 flags
         * 非 accmode; 宿主实测此类 fd 无 splice
         * ops, 任一侧 -EINVAL, 已知 accmode
         * 错配先行 -EBADF (忠实 kind 只写入/
         * 只读出、inotify 出), 坏 offset 指针
         * -EFAULT、管道侧 offset 指针 -ESPIPE
         * 先行, 负 offset 不先行, 源数据不动。
         * guest 旧面 pipe->anon 先消费源再内层
         * 写失败, anon->pipe 撞内层读面, 无管
         * 道 anon 组合撞 -EINVAL (宿主
         * -EBADF 面), tee pipe->inotify 撞
         * -EINVAL。现双 fd 已用且任一侧 anon
         * 集即按宿主序纯插入, env 关亦生效;
         * 修正后语义一致面由 dual56 hook 让行
         * 记账, 坏址/ESPIPE 面回宿主结果不
         * 记账; 其余异类 kind 维持登记)。 */
        if (want && a0 < UK_NFD && k->fds[a0].used &&
            (nr == 76 ? a2 : a1) < UK_NFD &&
            k->fds[nr == 76 ? a2 : a1].used) {
            uk_fd *fi56 = &k->fds[a0];
            uk_fd *fo56 = &k->fds[nr == 76 ? a2 : a1];
            int ani56 = fi56->kind == UK_FD_EPOLL ||
                fi56->kind == UK_FD_EVENTFD ||
                fi56->kind == UK_FD_INOTIFY ||
                fi56->kind == UK_FD_SIGNALFD ||
                fi56->kind == UK_FD_TIMERFD ||
                fi56->kind == UK_FD_MQ ||
                fi56->kind == UK_FD_PIDFD;
            int ano56 = fo56->kind == UK_FD_EPOLL ||
                fo56->kind == UK_FD_EVENTFD ||
                fo56->kind == UK_FD_INOTIFY ||
                fo56->kind == UK_FD_SIGNALFD ||
                fo56->kind == UK_FD_TIMERFD ||
                fo56->kind == UK_FD_MQ ||
                fo56->kind == UK_FD_PIDFD;
            int kfi56 = fi56->kind == UK_FD_FILE ||
                fi56->kind == UK_FD_PIPE ||
                fi56->kind == UK_FD_PTY_MASTER ||
                fi56->kind == UK_FD_PTY_SLAVE ||
                fi56->kind == UK_FD_HOSTFILE ||
                fi56->kind == UK_FD_DEVNULL ||
                fi56->kind == UK_FD_SOCK ||
                fi56->kind == UK_FD_STDIO;
            int kfo56 = fo56->kind == UK_FD_FILE ||
                fo56->kind == UK_FD_PIPE ||
                fo56->kind == UK_FD_PTY_MASTER ||
                fo56->kind == UK_FD_PTY_SLAVE ||
                fo56->kind == UK_FD_HOSTFILE ||
                fo56->kind == UK_FD_DEVNULL ||
                fo56->kind == UK_FD_SOCK ||
                fo56->kind == UK_FD_STDIO;
            if (ani56 || ano56) {
                if (nr == 76 &&
                    ((a1 && uk_mem_check(k, a1, 8, 1)) ||
                     (a3 && uk_mem_check(k, a3, 8, 1))))
                    return -UK_EFAULT;
                if (nr == 76 &&
                    ((a1 && fi56->kind == UK_FD_PIPE) ||
                     (a3 && fo56->kind == UK_FD_PIPE)))
                    return -UK_ESPIPE;
                if ((kfi56 && (fi56->flags & 3) == 1) ||
                    (kfo56 && !((fo56->flags & 3) == 1 ||
                                (fo56->flags & 3) == 2)) ||
                    fo56->kind == UK_FD_INOTIFY)
                    return -UK_EBADF;
                return -UK_EINVAL;
            }
        }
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
                uint32_t free_cap = uk_pipe_space(op); /* init-boot phase32 */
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
                            /* distro phase105: iov[1][1]=1
                             * 标记目标满入队 (源空入队为
                             * 0), 服务面区分 slave 源
                             * master 关回码 EINVAL/EIO。 */
                            k->block_req.iov[1][1] = 1;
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
            /* distro phase104: splice pty slave 双向 master
             * 已关立即 EINVAL (phase103 登记; 宿主实测
             * slave->pipe / pipe->slave 均 EINVAL, 有数据
             * 亦然, pipe->slave 源不消费; 旧面内层 read
             * 回 0 EOF / write 回 EIO)。置于目标 pipe
             * 满/无读者判定之后 (满 NONBLOCK 先 EAGAIN,
             * 宿主口径)、源空预检之前 (空 pipe->slave
             * NONBLOCK 亦 EINVAL 先于 EAGAIN); len=0
             * 不入循环回 0。master 面 slave 已关维持
             * 内层口径 (无数据 EIO/有数据搬成/pipe->
             * master 搬成, 宿主实测一致); 源空阻塞中
             * master 关 options=12 服务面 EIO
             * (phase103), 目标满阻塞中 master 关腾空后
             * EINVAL (phase105), 与立即面区分。console 非
             * pty slave 面不入。 */
            if (nr == 76 && !done &&
                ((k->fds[in_fd].kind == UK_FD_PTY_SLAVE &&
                  k->fds[in_fd].obj >= 0 &&
                  k->fds[in_fd].obj < UK_NTTY &&
                  !k->ttys[k->fds[in_fd].obj].console &&
                  k->ttys[k->fds[in_fd].obj].master_open <= 0) ||
                 (out_fd < UK_NFD && k->fds[out_fd].used &&
                  k->fds[out_fd].kind == UK_FD_PTY_SLAVE &&
                  k->fds[out_fd].obj >= 0 &&
                  k->fds[out_fd].obj < UK_NTTY &&
                  !k->ttys[k->fds[out_fd].obj].console &&
                  k->ttys[k->fds[out_fd].obj].master_open <= 0)))
                return -UK_EINVAL;
            /* distro phase107: splice pipe -> O_APPEND 文件
             * 目标立即 EINVAL (phase103 登记; 宿主实测源
             * 空/有数据均然、源不消费, len=0 不入循环回
             * 0; O_APPEND 源 -> pipe 照搬不拒)。置于源空
             * 预检之前, 空 pipe 不阻塞。旧面有数据照搬入
             * 文件、空 pipe sibling 永不唤醒。 */
            if (nr == 76 && out_fd < UK_NFD &&
                k->fds[out_fd].used &&
                k->fds[out_fd].kind == 0 &&
                (k->fds[out_fd].flags & 0x400u))
                return done ? (int32_t)done : -UK_EINVAL;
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
            /* distro phase103: splice 源空、目标有空间阻塞面
             * (phase98 登记: sock/pty 源空仍走内层 read
             * waiter 未专项)。实测旧面 sibling splice
             * stream/dgram sock 空 -> pipe 永不唤醒 (90s),
             * pty slave 空 -> pipe 误回 1、对端关误回 0
             * (宿主 EIO), pipe 空 -> sock/pty slave 永不
             * 唤醒, pipe 空 -> 文件数据不入目标。宿主口径:
             * stream 对端关 EOF 0, dgram 对端关仍阻塞,
             * pty 对端关 EIO, pipe 写者全关 EOF 0。
             * 现源空预检同 phase87 形态: sock/dgram/pty
             * 源 -> pipe 目标复用 phase98 options=12 waiter
             * (服务面源空继续等/EOF/EIO/dgram 不回 EOF
             * 已备), pipe 源 -> pty slave/sock 复用 phase91
             * options=10、-> memfs 文件//dev/null 复用
             * phase90 options=9。目标 pipe 满/无读者已在
             * 上面先行处置, 此处目标 pipe 必有空间。
             * EOF/ENOTCONN/对端已关等立即面不预检, 交内层
             * 原样回; SO_RCVTIMEO/VTIME/VMIN=0 轮询面不
             * 预检 (waiter 无 deadline, 登记); off_in
             * 非空 sock/pty 源不预检 (内层 ESPIPE 面);
             * O_APPEND 文件目标不预检 (offset 快照面)。
             * NONBLOCK 标志/源 fd O_NONBLOCK 立即 EAGAIN,
             * done>0 回部分量不阻塞。 */
            if (nr == 76 && in_fd < UK_NFD &&
                k->fds[in_fd].used && out_fd < UK_NFD &&
                k->fds[out_fd].used) {
                uk_fd *fi = &k->fds[in_fd];
                uk_fd *fo = &k->fds[out_fd];
                int skind = 0;
                if (!a1 && fo->kind == UK_FD_PIPE &&
                    fo->obj >= 0 && fo->obj < UK_NPIPE) {
                    if (fi->kind == UK_FD_SOCK &&
                        fi->obj >= 0 && fi->obj < UK_NSOCK) {
                        uk_sock *so = &k->socks[fi->obj];
                        if (so->used && so->family == 1 &&
                            so->hostfd < 0 &&
                            so->rcvtimeo_ms < 0) {
                            if (so->type == 2 && !so->head)
                                skind = 5;
                            else if (so->type == 1 &&
                                     !so->qbytes &&
                                     so->connected &&
                                     !so->shutdown_rd &&
                                     !so->peer_closed &&
                                     so->peer >= 0 &&
                                     so->peer < UK_NSOCK &&
                                     k->socks[so->peer].used &&
                                     k->socks[so->peer].gen ==
                                         so->peer_gen &&
                                     !k->socks[so->peer]
                                          .shutdown_wr)
                                skind = 3;
                        }
                    } else if ((fi->kind ==
                                    UK_FD_PTY_SLAVE ||
                                fi->kind ==
                                    UK_FD_PTY_MASTER) &&
                               fi->obj >= 0 &&
                               fi->obj < UK_NTTY) {
                        uk_tty *t = &k->ttys[fi->obj];
                        /* distro phase107: packet mode
                         * master 源同预检 (phase103 登记;
                         * 状态字节待投递时不预检交内层
                         * 立即投递, 服务面搬运加
                         * TIOCPKT_DATA=0 前缀); raw
                         * VMIN>已到字节同预检等待满
                         * VMIN (旧面内层 read 部分回)。 */
                        if (!t->console &&
                            !(fi->kind ==
                                  UK_FD_PTY_MASTER &&
                              t->packet && t->pkt_q66_len) && /* INIT66 */
                            ((t->tio.lflag & UK_TC_ICANON) ||
                             t->tio.cc[6] || t->tio.cc[5])) {
                            /* distro phase109: VTIME>0 同预检
                             * (VMIN=0 空等 VTIME 回 0、VMIN
                             * 未满字节间到期搬部分); need=
                             * min(want,VMIN)。 */
                            uint32_t need109 =
                                (want - done) < t->tio.cc[6]
                                ? (want - done) : t->tio.cc[6];
                            if (fi->kind ==
                                    UK_FD_PTY_SLAVE &&
                                t->master_open > 0 &&
                                /* phase113: 排队读者预检阻塞
                                 * 等晋升; 队首已到期不预检交
                                 * 内层回部分/0。 */
                                (uk_tty_vtime_queued(t,
                                     uk_tls_tid ? uk_tls_tid
                                                : k->cur_pid) ||
                                 !(t->in_vtime_deadline_ms &&
                                   uk_wall_ms() >=
                                       t->in_vtime_deadline_ms &&
                                   !uk_tty_vtime_queued(t,
                                       uk_tls_tid ? uk_tls_tid
                                                  : k->cur_pid))) &&
                                (uk_tty_vtime_queued(t,
                                     uk_tls_tid ? uk_tls_tid
                                                : k->cur_pid) ||
                                 ((t->tio.lflag &
                                   UK_TC_ICANON)
                                      ? !t->in_len
                                      : (t->tio.cc[6]
                                             ? t->in_len < need109
                                             : (t->tio.cc[5] &&
                                                !t->in_len)))))
                                skind = 2;
                            else if (fi->kind ==
                                         UK_FD_PTY_MASTER &&
                                     !t->out_len &&
                                     t->slave_open > 0)
                                /* distro phase112: master
                                 * 源 out_stopped 有数据亦
                                 * 预检入队/EAGAIN, 同普通
                                 * read; 旧面只看 out_len
                                 * 空, sibling splice 落内层
                                 * read waiter 搬暂停输出。 */
                                skind = 4;
                        }
                    }
                    if (skind) {
                        if (done) return (int32_t)done;
                        if ((a5 & 2u) ||
                            (fi->flags & 0x800u)) {
                            k->block_req.kind = 0;
                            return -UK_EAGAIN;
                        }
                        k->block_req.kind = 8;
                        k->block_req.obj = fo->obj;
                        k->block_req.timeout_ms = -1;
                        if (skind == 2) {
                            uk_tty *t109 = &k->ttys[fi->obj];
                            if (!(t109->tio.lflag &
                                  UK_TC_ICANON) &&
                                t109->tio.cc[5]) {
                                /* phase113: 入读者队列, timeout
                                 * 只取自身队首截止, 排队 -1。 */
                                uint32_t rtid113 = uk_tls_tid
                                    ? uk_tls_tid : k->cur_pid;
                                int qi113 = uk_tty_vtime_register(
                                    t109, rtid113);
                                int64_t now109 = uk_wall_ms();
                                if (qi113 == 0 &&
                                    t109->vtime_dls[0] > now109)
                                    k->block_req.timeout_ms =
                                        t109->vtime_dls[0] - now109;
                            }
                        }
                        k->block_req.options = 12;
                        k->block_req.buf = 0;
                        k->block_req.len = want - done;
                        k->block_req.iov[0][0] =
                            (uint64_t)skind;
                        k->block_req.iov[0][1] =
                            (uint64_t)(uint32_t)fi->obj;
                        k->block_req.iov[1][0] = in_fd;
                        k->block_req.iov[1][1] = 0;
                        k->block_req.iovcnt = 2;
                        return -UK_EAGAIN;
                    }
                } else if (fi->kind == UK_FD_PIPE &&
                           fi->obj >= 0 &&
                           fi->obj < UK_NPIPE &&
                           !k->pipes[fi->obj].len &&
                           k->pipes[fi->obj].writers > 0 &&
                           (((fo->kind == UK_FD_PTY_SLAVE ||
                              fo->kind == UK_FD_PTY_MASTER) &&
                             fo->obj >= 0 &&
                             fo->obj < UK_NTTY) ||
                            (fo->kind == UK_FD_SOCK &&
                             fo->obj >= 0 &&
                             fo->obj < UK_NSOCK) ||
                            (fo->kind == 0 &&
                             !(fo->flags & 0x400u)) ||
                            (fo->kind == UK_FD_DEVNULL &&
                             fo->dev == 0))) {
                    uint64_t ooff = fo->off;
                    if (done) return (int32_t)done;
                    if ((a5 & 2u) ||
                        (fi->flags & 0x800u)) {
                        k->block_req.kind = 0;
                        return -UK_EAGAIN;
                    }
                    if (a3) memcpy(&ooff, k->mem + a3, 8);
                    k->block_req.kind = 8;
                    k->block_req.obj = fi->obj;
                    k->block_req.timeout_ms = -1;
                    k->block_req.buf = 0;
                    k->block_req.len = want - done;
                    if (fo->kind == UK_FD_PTY_SLAVE ||
                        fo->kind == UK_FD_PTY_MASTER ||
                        fo->kind == UK_FD_SOCK) {
                        /* distro phase107: pipe 空 ->
                         * pty master 目标同 options=10
                         * (目标类 4, phase103 登记; 旧面
                         * 内层 read waiter sibling 永不
                         * 唤醒), 服务面经 uk_tty_input
                         * 入 inq。 */
                        k->block_req.options = 10;
                        k->block_req.iov[0][0] =
                            fo->kind == UK_FD_PTY_SLAVE
                                ? 2
                                : fo->kind ==
                                          UK_FD_PTY_MASTER
                                      ? 4 : 3;
                        k->block_req.iov[0][1] =
                            (uint64_t)(uint32_t)fo->obj;
                    } else {
                        k->block_req.options = 9;
                        k->block_req.iov[0][0] =
                            fo->kind == 0 ? 0 : 1;
                        k->block_req.iov[0][1] =
                            fo->kind == 0
                                ? fo->file
                                : (uint64_t)(uint32_t)fo->dev;
                    }
                    k->block_req.iov[1][0] = ooff;
                    k->block_req.iov[1][1] = a3;
                    k->block_req.iov[2][0] = out_fd;
                    k->block_req.iov[2][1] = 0;
                    k->block_req.iovcnt = 3;
                    return -UK_EAGAIN;
                }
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
                  off += (uint32_t)w; uk_mem_direct_write70(k, a1, &off, 8); /* phase74 */
              }
              if (nr == 76 && a3 && w > 0) {
                  uint64_t off; memcpy(&off, k->mem + a3, 8);
                  off += (uint32_t)w; uk_mem_direct_write70(k, a3, &off, 8); /* phase74 */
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
                       k->fds[out_fd].kind == UK_FD_PTY_MASTER ||
                       k->fds[out_fd].kind == UK_FD_SOCK)) {
                      /* distro phase108: pipe -> master
                       * inq 满同 options=11 类 4 (phase107
                       * 登记); 旧面 options=2 scratch 重放
                       * 写已放回源的数据, 源重复不消费。 */
                      int64_t ioff = -1, ooff = -1;
                      if (a1) memcpy(&ioff, k->mem + a1, 8);
                      if (a3) memcpy(&ooff, k->mem + a3, 8);
                      uk_copy_block_target(
                          k, in_fd, a1, ioff, out_fd, a3, ooff,
                          &k->fds[in_fd], &k->fds[out_fd],
                          want - done, 0); /* phase102: splice dev 源维持登记 */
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
        /* dual47: vmsplice len0/iovcnt0 宿主序分发
         * 修正 (phase40 保守让行登记面外: 宿主
         * 实测坏 flags -EINVAL 先行、坏/O_PATH fd
         * -EBADF 次之、iovcnt<0/>1024 -EINVAL、
         * iov 表不可读 -EFAULT 先于管道 kind 查、
         * 零总长任 kind 回 0 含管道读端/普通文件/
         * devnull/目录/socket、iovcnt0 NULL/坏指针
         * 回 0、全零段坏/NULL 基址回 0、17..1024
         * 零段回 0。旧面非管道零总长 -EINVAL、
         * O_PATH 管道零总长回 0、iovcnt>16 零总长
         * -EINVAL、iovcnt0 坏指针 -EFAULT、非管道
         * 坏表 -EINVAL 先于 -EFAULT。现 flags/fd
         * 已用查后纯插入宿主序: O_PATH -EBADF、
         * iovcnt>1024 (负数 uint32 形同) -EINVAL、
         * iovcnt0 回 0、表不可读 -EFAULT、全零回
         * 0, env 关亦生效; len>0 落回既有 kind/
         * 16 段上限面不动。修正后语义一致面由
         * dual47 hook 让行记账, 未用 fd/坏表/超
         * 范围面回宿主结果不记账)。 */
        if (k->fds[a0].flags & UK_O_PATH)
            return -UK_EBADF;
        if (a2 > 1024) return -UK_EINVAL;
        if (!a2) return 0;
        if (uk_mem_check(k, a1, a2 * 16u, 1))
            return -UK_EFAULT;
        { uint32_t i47; int zero47 = 1;
          for (i47 = 0; i47 < a2; i47++) {
              uint64_t len47;
              memcpy(&len47,
                     k->mem + a1 + i47 * 16u + 8, 8);
              if (len47) { zero47 = 0; break; }
          }
          if (zero47) return 0; }
        /* dual49: vmsplice len>0 非管道面宿主序
         * 分发修正 (phase48 登记分叉: 宿主实测
         * 正总长入普通文件/目录/devnull/devzero/
         * socket/eventfd/memfd 全 -EBADF, 段数
         * 1/17、GIFT/NONBLOCK/MORE 同, 坏段基址
         * 不先于 -EBADF; 坏 flags -EINVAL 先行
         * (上方已查), 单段长 >INT64_MAX -EINVAL、
         * 段长和溢出 INT64_MAX -EFAULT 先于
         * -EBADF。旧面非管道正总长恒 -EINVAL。
         * 现 dual47 零总长面后纯插入: 非管道扫
         * 段长, >INT64_MAX 回 -EINVAL、和溢出回
         * -EFAULT、余回 -EBADF, env 关亦生效;
         * 管道面落回 dual48/既有面不动。修正后
         * 语义一致面由 dual49 hook 让行记账, 坏
         * flags/巨大/溢出面回宿主结果不记账。
         * 管道读端正总长宿主阻塞登记不碰。) */
        if (k->fds[a0].kind != UK_FD_PIPE) {
            uint32_t i49; uint64_t sum49 = 0;
            for (i49 = 0; i49 < a2; i49++) {
                uint64_t len49;
                memcpy(&len49,
                       k->mem + a1 + i49 * 16u + 8, 8);
                if (len49 > 0x7fffffffffffffffull)
                    return -UK_EINVAL;
                if (len49 > 0x7fffffffffffffffull - sum49)
                    return -UK_EFAULT;
                sum49 += len49;
            }
            return -UK_EBADF;
        }
        /* dual48: vmsplice len>0 段数 17..1024 扩面
         * (phase41 让行/分发段数上限 16 登记面:
         * 宿主实测 17x1/1024x1 回 16、32x100 回
         * 1600, 每非零段占管道 16 个 buffer 之一
         * 余段部分返回待重试, 16 零段+5 回 5 零
         * 段不占 buffer, 坏段在 3 好段后回 3 部
         * 分落入, 满管道非阻塞 EAGAIN, 无读者
         * EPIPE, 坏 flags/巨大段长 EINVAL。旧面
         * iovcnt>16 正总长恒 -EINVAL。现纯插入:
         * 有效面为前 16 个非零段, 原子/阻塞整段
         * 等待面把该 <=16 非零段压缩入既有 kind8
         * options5 快照, 即时面逐段写内层至第
         * 16 非零段止, 第 16 非零段后段不校验
         * 不搬运同宿主部分返回, env 关亦生效。
         * 非管道正总长维持既有 -EINVAL 口径 (宿
         * 主 -EBADF 分叉登记不本轮改)。修正后语
         * 义一致面由 dual48 hook 让行记账。管道
         * buffer 占用态 guest 无对象 (字节环),
         * 部分 buffer 满仍取 16 非零段登记。) */
        if (a2 > 16) {
            uint64_t snap48[16][2];
            uint64_t eff48 = 0;
            uint32_t i48, nz48 = 0, done48 = 0;
            if (k->fds[a0].kind != UK_FD_PIPE)
                return -UK_EINVAL;
            for (i48 = 0; i48 < a2 && nz48 < 16; i48++) {
                uint64_t base48, len48;
                memcpy(&base48, k->mem + a1 + i48 * 16u, 8);
                memcpy(&len48,
                       k->mem + a1 + i48 * 16u + 8, 8);
                if (!len48) continue;
                snap48[nz48][0] = base48;
                snap48[nz48][1] = len48;
                nz48++;
                eff48 += len48 > 0x7ffff000ull ?
                    0x7ffff001ull : len48;
                if (eff48 > 0x7ffff000ull)
                    eff48 = 0x7ffff001ull;
            }
            if (k->fds[a0].obj >= 0 &&
                k->fds[a0].obj < UK_NPIPE &&
                k->pipes[k->fds[a0].obj].readers > 0 &&
                eff48 && eff48 <= 0x7fffffffull &&
                (eff48 <= 4096 ||
                 (eff48 <= uk_pipe_cap(
                      &k->pipes[k->fds[a0].obj]) &&
                  !(a3 & 2u) &&
                  !(k->fds[a0].flags & 0x800u)) ||
                 (eff48 > uk_pipe_cap(
                      &k->pipes[k->fds[a0].obj]) &&
                  !(a3 & 2u) &&
                  !(k->fds[a0].flags & 0x800u) &&
                  k->pipes[k->fds[a0].obj].len >=
                      uk_pipe_cap(
                          &k->pipes[k->fds[a0].obj]))) &&
                uk_pipe_space(&k->pipes[k->fds[a0].obj]) <
                    eff48) {
                if (!(a3 & 2u) &&
                    !(k->fds[a0].flags & 0x800u)) {
                    k->block_req.kind = 8;
                    k->block_req.options = 5;
                    k->block_req.obj = k->fds[a0].obj;
                    k->block_req.buf = a1;
                    k->block_req.len = (uint32_t)eff48;
                    k->block_req.timeout_ms = -1;
                    memcpy(k->block_req.iov, snap48,
                           nz48 * 16u);
                    k->block_req.iovcnt = nz48;
                } else k->block_req.kind = 0;
                return -UK_EAGAIN;
            }
            for (i48 = 0; i48 < nz48; i48++) {
                uint32_t save48[9]; int32_t r48;
                if (snap48[i48][0] > UK_MEM ||
                    snap48[i48][1] > UK_MEM ||
                    snap48[i48][0] + snap48[i48][1] >
                        UK_MEM)
                    return done48 ? (int32_t)done48 :
                                    -UK_EFAULT;
                memcpy(save48, k->reg, sizeof(save48));
                k->reg[0] = a0;
                k->reg[1] = (uint32_t)snap48[i48][0];
                k->reg[2] = (uint32_t)snap48[i48][1];
                k->reg[8] = 64;
                { const char *sv48 = k->guest_hook_comm;
                  k->guest_hook_comm = "vmsplice";
                  r48 = ukx_sys_inner_nofilter(k);
                  k->guest_hook_comm = sv48; }
                memcpy(k->reg, save48, sizeof(save48));
                if (r48 < 0) {
                    if (a3 & 2u) k->block_req.kind = 0;
                    return done48 ? (int32_t)done48 : r48;
                }
                done48 += (uint32_t)r48;
                if ((uint32_t)r48 < snap48[i48][1]) break;
            }
            return (int32_t)done48;
        }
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
                 (tot <= uk_pipe_cap(&k->pipes[k->fds[a0].obj]) && !(a3 & 2u) &&
                  !(k->fds[a0].flags & 0x800u)) ||
                 (tot > uk_pipe_cap(&k->pipes[k->fds[a0].obj]) && !(a3 & 2u) &&
                  !(k->fds[a0].flags & 0x800u) &&
                  k->pipes[k->fds[a0].obj].len >= uk_pipe_cap(&k->pipes[k->fds[a0].obj]))) &&
                uk_pipe_space(&k->pipes[k->fds[a0].obj]) < tot /* init-boot phase32 */) {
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
        int32_t fi; char guest63[UK_PATH_CAP];
        if (!a0) { s->acct_on = 0; s->acct_path[0] = 0;
                   uk_cap_hook(k, "sys_pacct", "acct"); /* phase13 */
                   return 0; }
        e = ukx_path_guest(k, (uint32_t)-100, a0, mpath,
                           sizeof(mpath), guest63, sizeof(guest63));
        if (e) return e;
        fi = uk_file_find(k, mpath);
        if (fi < 0) {
            /* dual-diff phase3: 真内核 acct 要求记账文件已存在,
             * 缺失回 ENOENT 不创建 (acct(2)); 旧面无条件新建
             * memfs 条目假成功。rootfs lower 已有文件仍 copy-up
             * 上层条目供退出追加, whiteout 已删面同缺失。 */
            if (ukx_path_is_dir(k, mpath) ||
                uk_is_dir_guest(k, guest63))
                return -UK_EISDIR;
            if (uk_persist_whiteouted(k, mpath) ||
                !uk_persist_lower_exists(k, mpath))
                return -UK_ENOENT;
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
        /* intercept phase63: acct 路径遍历祖先搜索此前
         * 零 dac 决策 (私有中间/最终链接); 成功点补并集,
         * NULL 关闭/EISDIR 不计。 */
        uk_ancestor_search_hook_link(k, guest63, NULL, "acct", 0);
        return 0; }
    case 92: { /* personality: 存储回读 */
        int pi = ukx_px(k, p->pid);
        /* DIRECT-EXEC-INIT46: 真内核 personality(unsigned int)
         * 无 persona/flag 位校验, 任意 32 位值 (除查询哨兵
         * 0xffffffff) 均存入回旧值 (宿主 root/nobody 实测
         * 13/0x7fffffff/0x80000000/0xfffffffe 全接受); 高
         * 32 位垃圾由分发层 int 参数口径回 -ENOSYS 不入此面。
         * 旧面低字节 >12
         * 或未知 flag 位回 EINVAL 为发明校验, 已删。未知位
         * plain exec 保留, secureexec 只清 0x740000
         * (INIT45)。 */
        uint32_t pers = (uint32_t)a0;
        if (pi < 0) return -UK_ENOSPC;
        if (pers == 0xffffffffu) return s->px[pi].personality;
        /* intercept phase22: personality 写面此前零决策点;
         * 进程属性写评 process:setattr 自域, READ_IMPLIES_EXEC
         * (0x0400000) 另评 process:execmem (真内核同面)。
         * 统一试走最好只放行, 查询不决策。 */
        uk_secore_proc_hook(k, p, "setattr", "personality");
        if (pers & 0x0400000u)
            uk_secore_proc_hook(k, p, "execmem",
                                "personality_execmem");
        { int old = s->px[pi].personality;
          s->px[pi].personality = (int)pers; return old; } }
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
                /* CVE phase53: 先回收再写回 (宿主实测 infop/
                 * rusage 跨页 EFAULT 子进程已回收); rusage
                 * 先于 infop 部分写 (rusage 故障 infop 不动,
                 * infop 故障 rusage 已写), rusage 144B 零值
                 * 同 wait4 登记口径。只放行。 */
                if (c->state == 3 && !(a3 & 0x1000000u)) c->used = 0;
                if (a4) {
                    uint8_t ru[144]; memset(ru, 0, sizeof(ru));
                    if (uk_copy_to_user_partial(k, a4, ru, 144))
                        return -UK_EFAULT;
                }
                if (a2 && uk_copy_to_user_partial(k, a2, v, 128))
                    return -UK_EFAULT;
                return 0;
            }
        }
        if (!have) return -UK_ECHILD;
        if (a3 & 1) { /* WNOHANG: infop 清零, rusage 不动
                         (CVE phase53 宿主实测) */
            uint8_t v[128]; memset(v, 0, sizeof(v));
            if (a2 && uk_copy_to_user_partial(k, a2, v, 128))
                return -UK_EFAULT;
            return 0;
        }
        k->block_req.kind = 4; k->block_req.obj = -1;
        /* CVE phase55: poll_addr 1=waitid, poll_nfds=idtype,
         * wait_pid=id, options 原样 (WEXITED/WNOWAIT 面),
         * buf=rusage, len=infop; 旧面 options 硬编码
         * 1|2|8 且 infop/rusage 不入 waiter, sibling
         * 完成面恒回 pid 不写回。 */
        k->block_req.wait_pid = (int32_t)a1;
        k->block_req.options = a3;
        k->block_req.status_addr = 0;
        k->block_req.buf = a4; k->block_req.len = a2;
        k->block_req.poll_addr = 1; k->block_req.poll_nfds = a0;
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
        s->px[pi].unshare_flags |= a0;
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
            /* dual-diff phase4: 短镜像此前与坏指针同回
             * EFAULT; 真内核先拷 len 字节 (坏指针 EFAULT,
             * len=0 拷空成功), 再对短/非 ELF 镜像 ENOEXEC。 */
            if (a1 < 18) {
                if (a1 && ukx_gread(k, a0, hdr, a1))
                    return -UK_EFAULT;
                return -UK_ENOEXEC;
            }
            if (ukx_gread(k, a0, hdr, 18)) return -UK_EFAULT;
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
            uk_mem_direct_write70(k, a1, s->syslog_buf, n); /* phase74 */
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
        /* DIRECT-EXEC-INIT40: 参数面校验先于 pid 反查
         * (宿主探针钉版): pid<0 (pid_t 低 32 位符号)
         * EINVAL 非 ESRCH; attr/param 指针 NULL EINVAL
         * 非 EFAULT (118/121/274/275 的 a1, 119 的 a2);
         * getattr flags!=0/size<48/size>4096、setattr
         * flags!=0 亦 EINVAL 先于坏 pid ESRCH。 */
        uk_proc *tq;
        if ((int32_t)a0 < 0) return -UK_EINVAL;
        if ((nr == 118 || nr == 121 || nr == 274 ||
             nr == 275) && !a1) return -UK_EINVAL;
        if (nr == 119 && !a2) return -UK_EINVAL;
        if (nr == 275 && (a3 || a2 < 48 || a2 > 4096))
            return -UK_EINVAL;
        if (nr == 274 && a2) return -UK_EINVAL;
        /* rootfs-boot phase11: pid 参数按调用者视图反查
         * (ns 内 ns_pid/ns_tid, 全局号 ESRCH) */
        tq = a0 ? uk_pid_param_target(k, p, a0) : p;
        uint32_t pid; int pi;
        if (!tq) return -UK_ESRCH;
        pid = tq->pid;
        pi = ukx_px(k, pid);
        if (pi < 0) return -UK_ENOSPC;
        if (nr == 120) /* DIRECT-EXEC-INIT38: getscheduler
                         * 回读 policy|SCHED_RESET_ON_FORK
                         * (宿主探针钉版, 与 getattr flags
                         * bit0 同源) */
            return (int32_t)((uint32_t)s->px[pi].sched_policy |
                   (s->px[pi].sched_reset_on_fork
                        ? 0x40000000u : 0u));
        if (nr == 121) {
            uint8_t v[4]; uk_put32(v, 0, (uint32_t)s->px[pi].sched_prio);
            return vm_write(k, a1, v, 4) ? -UK_EFAULT : 0;
        }
        if (nr == 275) { /* sched_getattr */
            /* DIRECT-EXEC-INIT34: 56B 形 (util_min@48/
             * util_max@52, nice@16)。DIRECT-EXEC-INIT40
             * size 语义 (宿主探针钉版): size 字段回
             * min(a2,56) (48..55 回 a2 本身), 只写该
             * 字节数; a2>56 尾部清零至 a2 (clear_user
             * 形), 界外/flags/NULL 已在入口校验。 */
            uint8_t v[56]; memset(v, 0, sizeof(v));
            uk_put32(v, 0, a2 < 56 ? (uint32_t)a2 : 56u);
            uk_put32(v, 4, (uint32_t)s->px[pi].sched_policy);
            /* DIRECT-EXEC-INIT35: sched_flags 回读仅
             * RESET_ON_FORK 位 (RECLAIM/DL_OVERRUN 不回读,
             * 宿主探针钉版)。 */
            uk_put32(v, 8, (s->px[pi].sched_reset_on_fork ? 1u : 0u) |
                     (s->px[pi].sched_policy == 6
                          ? s->px[pi].dl_flags : 0u));
            uk_put32(v, 16, (uint32_t)s->px[pi].nice);
            uk_put32(v, 20, (uint32_t)s->px[pi].sched_prio);
            /* DIRECT-EXEC-INIT36: deadline 参数回读
             * runtime@24/deadline@32/period@40, 非
             * deadline 恒零 (宿主 fair runtime 为实际
             * 消耗, guest 零模型登记)。 */
            if (s->px[pi].sched_policy == 6) {
                ukx_put64(v, 24, s->px[pi].dl_runtime);
                ukx_put64(v, 32, s->px[pi].dl_deadline);
                ukx_put64(v, 40, s->px[pi].dl_period);
            }
            uk_put32(v, 48, s->px[pi].util_min);
            uk_put32(v, 52, s->px[pi].util_max);
            if (vm_write(k, a1, v, a2 < 56 ? a2 : 56))
                return -UK_EFAULT;
            if (a2 > 56) { /* INIT40 尾部清零至 a2 */
                static const uint8_t z[256] = {0};
                uint32_t off = 56;
                while (off < a2) {
                    uint32_t n = a2 - off > 256
                                     ? 256 : (uint32_t)(a2 - off);
                    if (vm_write(k, a1 + off, z, n))
                        return -UK_EFAULT;
                    off += n;
                }
            }
            return 0;
        }
        if (nr == 274) { /* sched_setattr(pid, attr, flags) BU6:
                           * a2 是 flags 非 size, size 在 attr 首 u32 */
            uint8_t v[56]; uint32_t asz;
            /* DIRECT-EXEC-INIT35: syscall flags 参数须 0
             * (RESET_ON_FORK 在 attr.sched_flags, 宿主探针
             * flags=1 亦 EINVAL; 旧 &~1 放行修正)。 */
            if (a2) return -UK_EINVAL;
            if (uk_mem_check(k, a1, 48, 1)) return -UK_EFAULT;
            memset(v, 0, sizeof(v));
            memcpy(v, k->mem + a1, 48);
            memcpy(&asz, v, 4);
            /* DIRECT-EXEC-INIT39: attr.size 语义 (宿主探针
             * 钉版): size==0 按 56 生效; 0<size<48 与
             * size>4096 回 E2BIG; size>56 尾部须全零否则
             * E2BIG, 尾部越界 EFAULT。校验全在决策前。 */
            if (!asz) asz = 56;
            if (asz < 48 || asz > 4096) return -UKX_E2BIG;
            if (asz >= 56) {
                if (uk_mem_check(k, a1, 56, 1)) return -UK_EFAULT;
                memcpy(v + 48, k->mem + a1 + 48, 8);
            }
            if (asz > 56) {
                uint32_t ti;
                if (uk_mem_check(k, a1, asz, 1))
                    return -UK_EFAULT;
                for (ti = 56; ti < asz; ti++)
                    if (k->mem[a1 + ti]) return -UKX_E2BIG;
            }
            /* intercept phase34: policy 校验须在决策之前
             * (此前坏 policy EINVAL 亦记 FINDING, 与 phase12
             * setparam 口径不一致)。
             * DIRECT-EXEC-INIT35: sched_flags 余位语义 (宿主
             * 探针钉版): 未知位 (~0x7f) EINVAL 无部分生效;
             * KEEP_POLICY 0x08 时 policy 字段忽略且不校验,
             * 有效 policy 为现值; KEEP_PARAMS 0x10 时
             * nice/prio 保留现值 (nice 字段不校验), 但 prio
             * 字段仍按有效 policy 校验; prio 校验 fair
             * (0/3/5)/deadline(6) 须 0, RT(1/2) 须 1..99;
             * RECLAIM 0x02/DL_OVERRUN 0x04 非 deadline 接受
             * 不回读; nice 超界夹取 [-20,19] 非 EINVAL
             * (INIT34 口径修正)。 */
            { uint64_t sflags; uint32_t umin, umax, emin, emax;
              uint32_t pol, epol; int32_t priov;
              memcpy(&sflags, v + 8, 8);
              memcpy(&pol, v + 4, 4);
              memcpy(&priov, v + 20, 4);
              memcpy(&umin, v + 48, 4);
              memcpy(&umax, v + 52, 4);
              if (sflags & ~0x7full) return -UK_EINVAL;
              /* DIRECT-EXEC-INIT39: SCHED_EXT(7) 可进 (宿主
               * 6.12+ 探针), prio 须 0/nice fair 形同下。 */
              if (!(sflags & 0x08u) && (pol == 4 || pol > 7))
                  return -UK_EINVAL;
              epol = (sflags & 0x08u)
                         ? (uint32_t)s->px[pi].sched_policy : pol;
              if (epol == 1 || epol == 2) {
                  if (priov < 1 || priov > 99) return -UK_EINVAL;
              } else if (priov != 0) return -UK_EINVAL;
              /* DIRECT-EXEC-INIT34: uclamp 校验同在决策前,
               * 失败无 FINDING 无部分生效。UTIL_CLAMP_MIN
               * 0x20/MAX 0x40 才生效, 无标志值忽略保留现值;
               * 带标志须 size>=56, util>1024 或有效 min>max
               * EINVAL。 */
              if ((sflags & 0x60u) && asz < 56) return -UK_EINVAL;
              emin = (sflags & 0x20u) ? umin : s->px[pi].util_min;
              emax = (sflags & 0x40u) ? umax : s->px[pi].util_max;
              if (emin > 1024 || emax > 1024 || emin > emax)
                  return -UK_EINVAL;
              /* DIRECT-EXEC-INIT36: deadline 参数校验
               * (宿主探针钉版, 进入 deadline 本机 EPERM
               * 以 EINVAL/EPERM 区分校验面): 有效
               * policy=6 且非 (KEEP_PARAMS 且已在
               * deadline 保留) 时 runtime>=1024 且
               * runtime<=deadline<=period (period=0 取
               * deadline), 有效 period>=100000ns;
               * runtime>=2^44 移位溢出、带宽
               * (runtime<<20)/period=0 亦 EINVAL。
               * 非 deadline 字段忽略。DIRECT-EXEC-INIT37:
               * period 上界宿主二分钉版 4194304000ns
               * (4194304us), +1 起 EINVAL。 */
              if (epol == 6 &&
                  !((sflags & 0x10u) &&
                    s->px[pi].sched_policy == 6)) {
                  uint64_t rt, dl, per;
                  memcpy(&rt, v + 24, 8);
                  memcpy(&dl, v + 32, 8);
                  memcpy(&per, v + 40, 8);
                  if (!per) per = dl;
                  if (rt < 1024 || rt > dl || dl > per ||
                      per < 100000 || per > 4194304000ull ||
                      rt >= (1ull << 44) ||
                      ((rt << 20) / per) == 0)
                      return -UK_EINVAL;
              } }
            /* DIRECT-EXEC-INIT54: 写 zombie setattr 回
             * EPERM 不生效 (宿主探针钉版; 坏 policy 等
             * 校验面先 EINVAL, 故置校验全过后、决策前)。 */
            if (tq->state == 3) return -UK_EPERM;
            /* intercept-coverage phase12: sched_setattr 此前
             * 无决策点; 真内核 security_task_setscheduler ->
             * process:setsched 评估目标 (pid=0 自身)。校验后
             * 生效前决策, 只放行结果不变; 策略无 setsched
             * 权限面 perm-absent FINDING 预期。 */
            { uk_proc *q = pid == p->pid ? p : uk_proc_find(k, pid);
              uk_secore_proc_hook(k, q ? q : p, "setsched",
                                  "sched_setattr"); }
            /* DIRECT-EXEC-INIT35: 生效面。plain policy 字段
             * 真生效含 0 切回 OTHER (旧 policy=0 不覆盖修正);
             * KEEP_POLICY 保留现 policy; KEEP_PARAMS 保留
             * nice/prio; nice 仅 fair 有效 policy 写且夹取
             * [-20,19]; RESET_ON_FORK 按 attr 位存/清
             * (guest uid0 特权模型, 清除不 EPERM)。 */
            { uint64_t sflags; int32_t nicev, priov; uint32_t pol, epol;
              memcpy(&sflags, v + 8, 8);
              memcpy(&nicev, v + 16, 4);
              memcpy(&priov, v + 20, 4);
              memcpy(&pol, v + 4, 4);
              epol = (sflags & 0x08u)
                         ? (uint32_t)s->px[pi].sched_policy : pol;
              { int oldpol = s->px[pi].sched_policy;
              s->px[pi].sched_policy = (int)epol;
              if (!(sflags & 0x10u)) {
                  s->px[pi].sched_prio = priov;
                  if (epol == 0 || epol == 3 || epol == 5 ||
                        epol == 7) { /* INIT39 EXT nice */
                      if (nicev < -20) nicev = -20;
                      if (nicev > 19) nicev = 19;
                      s->px[pi].nice = nicev;
                  }
              }
              s->px[pi].sched_reset_on_fork = !!(sflags & 0x01u);
              /* DIRECT-EXEC-INIT51 钉版: deadline policy/
               * flags/参数存 px[pi], exec 不重置, exec 后
               * 切离清参数, fork 子继承 (门禁二段 ELF
               * getattr 逐字段回读)。
               * DIRECT-EXEC-INIT36: deadline 参数生效面。
               * KEEP_PARAMS 且已在 deadline 保留参数,
               * 否则存字段有效值 (period=0 存 deadline);
               * RECLAIM/DL_OVERRUN 位随 deadline 存读;
               * 切离 deadline 清参数与位。 */
              if (epol == 6) {
                  if (!((sflags & 0x10u) && oldpol == 6)) {
                      uint64_t rt, dl, per;
                      memcpy(&rt, v + 24, 8);
                      memcpy(&dl, v + 32, 8);
                      memcpy(&per, v + 40, 8);
                      s->px[pi].dl_runtime = rt;
                      s->px[pi].dl_deadline = dl;
                      s->px[pi].dl_period = per ? per : dl;
                  }
                  s->px[pi].dl_flags = (uint32_t)(sflags & 0x06u);
              } else {
                  s->px[pi].dl_runtime = 0;
                  s->px[pi].dl_deadline = 0;
                  s->px[pi].dl_period = 0;
                  s->px[pi].dl_flags = 0;
              }
              /* DIRECT-EXEC-INIT34: uclamp 仅对应标志位写。 */
              if (sflags & 0x20u)
                  memcpy(&s->px[pi].util_min, v + 48, 4);
              if (sflags & 0x40u)
                  memcpy(&s->px[pi].util_max, v + 52, 4); } }
            return 0;
        }
        /* 118 setparam / 119 setscheduler */
        { uint8_t v[4];
          if (uk_mem_check(k, nr == 118 ? a1 : a2, 4, 1))
              return -UK_EFAULT;
          memcpy(v, k->mem + (nr == 118 ? a1 : a2), 4);
          { int pr; uint32_t epol; memcpy(&pr, v, 4);
            /* DIRECT-EXEC-INIT38: setscheduler policy 可带
             * SCHED_RESET_ON_FORK 0x40000000 (宿主探针
             * 钉版), 其余高位/policy4/policy6 形 EINVAL
             * (INIT36: deadline 只 sched_setattr 可进);
             * prio 按有效 policy 校验 (RT 1..99, 其余须
             * 0; setparam 按现 policy), 决策前无部分
             * 生效。 */
            if (nr == 119) {
                if (a1 & ~0x40000007ull) return -UK_EINVAL;
                epol = (uint32_t)(a1 & 7u);
                if (epol == 4 || epol == 6) return -UK_EINVAL;
                /* INIT39: epol==7 SCHED_EXT 可进 */
            } else epol = (uint32_t)s->px[pi].sched_policy;
            if (epol == 1 || epol == 2) {
                if (pr < 1 || pr > 99) return -UK_EINVAL;
            } else if (pr != 0) return -UK_EINVAL;
            /* DIRECT-EXEC-INIT54: setscheduler 写 zombie
             * 回 EPERM 不生效 (宿主探针钉版, 校验先行);
             * setparam 写 zombie 成功 (prio 面同探针)。 */
            if (nr == 119 && tq->state == 3) return -UK_EPERM;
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
          if (nr == 119) {
              s->px[pi].sched_policy = (int)(a1 & 7u);
              /* DIRECT-EXEC-INIT38: RESET_ON_FORK 位随
               * setscheduler 存/清 (plain 清位宿主非特权
               * EPERM, guest uid0 同 setattr 口径允许);
               * setparam 不动该位。 */
              s->px[pi].sched_reset_on_fork =
                  !!(a1 & 0x40000000ull);
              /* DIRECT-EXEC-INIT36: setscheduler 切离
               * deadline 清参数 (policy=6 已拒)。 */
              s->px[pi].dl_runtime = 0;
              s->px[pi].dl_deadline = 0;
              s->px[pi].dl_period = 0;
              s->px[pi].dl_flags = 0;
          }
          return 0; } }
    case 122: { /* sched_setaffinity(pid, size, mask) phase69:
                 * 请求集存 per-proc 表供 getaffinity 回读。
                 * 宿主 Linux 实测口径: size=0 EINVAL; size<8
                 * 只读 size 字节 (size=1 mask=1 成功); 超集位
                 * (含不存在 cpu) 截断存储不报错; 与 online
                 * 交集空 EINVAL 且不改旧集; 坏 pid ESRCH。
                 * guest 画像单 CPU online={0}。
                 * DIRECT-EXEC-INIT41 (宿主探针钉版): len>0
                 * 先拷 mask (封顶 8 字节, mask 贴页尾
                 * size1024 成功), 坏/负 pid+NULL 回 EFAULT
                 * 先于 ESRCH; size0 不拷, 坏 pid+size0
                 * ESRCH、自身 size0 EINVAL (size0 判在 pid
                 * 反查后)。 */
        uint8_t v[8]; uint32_t n = a1 < 8 ? (uint32_t)a1 : 8;
        uint64_t mask = 0; int pi; uk_proc *tq;
        memset(v, 0, sizeof(v));
        if (a1) {
            if (uk_mem_check(k, a2, n, 1)) return -UK_EFAULT;
            memcpy(v, k->mem + a2, n);
            memcpy(&mask, v, 8);
        }
        /* rootfs-boot phase11: pid 参数视图反查 */
        tq = a0 ? uk_pid_param_target(k, p, a0) : p;
        if (!tq) return -UK_ESRCH;
        if (!a1) return -UK_EINVAL;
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
        /* OTHER0/FIFO1/RR2/BATCH3/IDLE5/DEADLINE6; 4 与 >6 无效。
         * DIRECT-EXEC-INIT42: policy 按 int 截断 (宿主探针
         * 钉版: 0x100000001 -> FIFO 99/1, RESET_ON_FORK
         * 位不剥 0x40000001 EINVAL)。 */
        int pol = (int32_t)a0;
        if (pol == 1 || pol == 2) return nr == 125 ? 99 : 1;
        if (pol == 0 || pol == 3 || pol == 5 || pol == 6 ||
            pol == 7) return 0; /* INIT39 EXT */
        return -UK_EINVAL; }
    case 127: case 423: { /* sched_rr_get_interval(_time64) */
        /* DIRECT-EXEC-INIT40: 负 pid EINVAL; 坏 pid 先
         * ESRCH 再判 NULL timespec EFAULT (宿主探针
         * 钉版; 旧 ukx_write_ts 对 addr=0 假成功)。
         * 间隔模型值 100ms 维持 (宿主实测 2ms 为宿主
         * 内核 time_slice 形, sysctl 仍 100, 登记不跟)。 */
        if ((int32_t)a0 < 0) return -UK_EINVAL;
        /* rootfs-boot phase11: pid 参数视图反查 */
        if (a0 && !uk_pid_param_target(k, p, a0))
            return -UK_ESRCH;
        if (!a1) return -UK_EFAULT;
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
            { uint64_t *own = uk_own_pending(k, p); /* lk53 */
              int in_own = own && (*own & bit);
              int in_proc = (p->pending & bit) &&
                  (!p->pending_target[sig] ||
                   p->pending_target[sig] == uk_tls_tid);
            if ((in_proc || in_own) && (mask & bit)) {
                /* lk59: RT 弹一份实例, 余份恢复 pending 位;
                 * siginfo 写该份 code@8/pid@16/uid@20/
                 * value@24 (旧面三发只回一份且 value 恒 0)。 */
                int code59 = 0; uint32_t pid59 = p->sig_sender_pid[sig];
                uint32_t uid59 = p->sig_sender_uid[sig];
                uint64_t val59 = 0;
                if (in_own) *own &= ~bit;
                else { p->pending &= ~bit;
                       p->pending_target[sig] = 0; }
                if (sig >= 32) {
                    uk_rt59_pop(p, sig, &code59, &pid59,
                                &uid59, &val59);
                    if (uk_rt59_has(p, sig)) {
                        if (in_own) *own |= bit;
                        else p->pending |= bit;
                    }
                }
                if (a1) {
                    uint8_t v[128]; memset(v, 0, sizeof(v));
                    uk_put32(v, 0, (uint32_t)sig);
                    uk_put32(v, 8, (uint32_t)code59);
                    uk_put32(v, 16, pid59);
                    uk_put32(v, 20, uid59);
                    uk_put64(v, 24, val59);
                    if (vm_write(k, a1, v, 128)) return -UK_EFAULT;
                }
                return sig;
            } }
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
         * 性面同 kill 口径决策。
         * intercept phase60: landlock scoped SIGNAL 接此面
         * (phase59 候选 1 销账): kill 已接、sigqueue 此前
         * 绕过 guest 自装自限。校验 (ESRCH/EINVAL) 先行,
         * 域外目标 EPERM 且不记 SELinux FINDING、不投递,
         * 同 kill 次序; 自身/同域/嵌套域放行。SELinux
         * 只放行不变。 */
        { int le = uk_landlock_signal_check(k, q);
          if (le) return le; }
        uk_secore_proc_hook(k, q, "signal",
                            nr == 138 ? "rt_sigqueueinfo"
                                      : "rt_tgsigqueueinfo");
        /* lk59: 解析 guest siginfo (code@8/value@24) 经
         * TLS 交发送面入 RT 队; 旧面 siginfo 全丢。坏
         * 指针 EFAULT, RT 队满 EAGAIN 不投递。 */
        if (sig >= 32) {
            uint64_t info59 = nr == 138 ? a2 : a3;
            if (uk_mem_check(k, info59, 32, 1))
                return -UK_EFAULT;
            if (q->rtq59_n >= 64) return -UK_EAGAIN;
            memcpy(&uk_tls_rt59_code, k->mem + info59 + 8, 4);
            memcpy(&uk_tls_rt59_value, k->mem + info59 + 24, 8);
            uk_tls_rt59_valid = 1;
        }
        if (sig) uk_sig_send(k, q, sig);
        uk_tls_rt59_valid = 0;
        return 0; }
    case 140: case 141: { /* setpriority/getpriority */
        /* rootfs-boot phase11: which=PRIO_PROCESS 时 who 按
         * 调用者视图反查并真作用目标 (此前忽略 who 恒作用
         * 自身, 坏 who 假成功)。
         * DIRECT-EXEC-INIT42 (宿主探针钉版): which/who 按
         * int 截断; which<0 或 >2 EINVAL; who<0 三面均
         * ESRCH; PRIO_PGRP/PRIO_USER 不再近似自身 --
         * who=0 取自身 pgid/real uid (DIRECT-EXEC-INIT52
         * 宿主探针钉版: euid!=ruid 时按 ruid 解析, 显式
         * euid 值 ESRCH, 旧面取 euid 为真缺陷),
         * 扫进程表真匹配集
         * (组按 pgid, 用户按 real uid), 无匹配 ESRCH;
         * get 回匹配集最高优先 (最小 nice) 的 20-nice,
         * set 夹取 [-20,19] 写全集。校验全在 SELinux
         * 决策前, 只放行不变。
         * DIRECT-EXEC-INIT53 (宿主探针钉版): zombie 入集,
         * nice 生前保留 (退出不清, 见 on_proc_exit),
         * set 写 zombie 生效; 回收后 ESRCH。 */
        int which = (int32_t)a0, who = (int32_t)a1, i;
        int found = 0, best = 19, nice;
        uk_proc *first = NULL;
        if (which < 0 || which > 2) return -UK_EINVAL;
        if (who < 0) return -UK_ESRCH;
        nice = (int32_t)a2;
        if (nice < -20) nice = -20;
        if (nice > 19) nice = 19;
        if (which == 0) {
            uk_proc *tq = who ? uk_pid_param_target(k, p,
                               (uint32_t)who) : p;
            int pi;
            if (!tq) return -UK_ESRCH;
            pi = ukx_px(k, tq->pid);
            if (pi < 0) return -UK_ENOSPC;
            if (nr == 141) return 20 - s->px[pi].nice;
            /* intercept-coverage phase12: setpriority 此前无
             * 决策点; 真内核 security_task_setnice ->
             * process:setnice 评估目标。只放行结果不变;
             * 策略无 setnice 权限面 perm-absent 预期。 */
            uk_secore_proc_hook(k, tq, "setnice",
                                "setpriority");
            s->px[pi].nice = nice;
            return 0;
        }
        for (i = 0; i < UK_NPROC; i++) {
            uk_proc *c = &k->procs[i]; int pi;
            if (!c->used) continue;
            if (which == 1) {
                uint32_t g = who ? (uint32_t)who : p->pgid;
                if (c->pgid != g) continue;
            } else {
                uint32_t u = who ? (uint32_t)who : p->uid; /* INIT52 */
                if (c->uid != u) continue;
            }
            pi = ukx_px(k, c->pid);
            if (pi < 0) return -UK_ENOSPC;
            if (!first) first = c;
            found = 1;
            if (s->px[pi].nice < best) best = s->px[pi].nice;
        }
        if (!found) return -UK_ESRCH;
        if (nr == 141) return 20 - best;
        uk_secore_proc_hook(k, first, "setnice",
                            "setpriority");
        for (i = 0; i < UK_NPROC; i++) {
            uk_proc *c = &k->procs[i]; int pi;
            if (!c->used) continue;
            if (which == 1) {
                uint32_t g = who ? (uint32_t)who : p->pgid;
                if (c->pgid != g) continue;
            } else {
                uint32_t u = who ? (uint32_t)who : p->uid; /* INIT52 */
                if (c->uid != u) continue;
            }
            pi = ukx_px(k, c->pid);
            if (pi >= 0) s->px[pi].nice = nice;
        }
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
                uk_dumpable_cred_change(p, p->euid, p->egid,
                                        old, uk_p_fsgid(p));
            }
        } else {
            old = uk_p_fsgid(p);
            if (a0 != 0xffffffffu &&
                (uk_has_cap(p, 6) || a0 == p->gid || a0 == p->egid ||
                 a0 == p->sgid || a0 == old)) {
                uk_cap_hook(k, "setgid", "setfsgid"); /* intercept phase20 */
                p->fsgid = a0; p->fsgid_set = 1;
                uk_dumpable_cred_change(p, p->euid, p->egid,
                                        uk_p_fsuid(p), old);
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
            /* distro phase143: 文件面 mode/属主同源 */
            s->mq[i].mode = ((uint32_t)a2 & 07777u) &
                            ~k->umask_val;
            s->mq[i].uid = p->euid; s->mq[i].gid = p->egid;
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
        /* guest phase41: accmode 查 (宿主实测 RDONLY
         * send EBADF; 旧面不查, proc-fd 重开亦然) */
        if ((k->fds[a0].flags & 3u) == 0) return -UK_EBADF;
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
        /* guest phase41: accmode 查 (宿主实测 WRONLY
         * receive EBADF; 旧面不查) */
        if ((k->fds[a0].flags & 3u) == 1) return -UK_EBADF;
        idx = k->fds[a0].obj;
        if (a2 < s->mq[idx].msgsize) return -UKX_EMSGSIZE;
        ae = ukx_mq_abs(k, a4, &remain_ms);
        if (ae == -UK_EINVAL || ae == -UK_EFAULT) return ae;
        /* SELinux phase86: copy-out 只查实际消息长+prio,
         * 不按 msgsize 整查 (小消息尾页 RO 宿主成功, 旧面
         * 误 EFAULT); 空队列不预查缓冲先阻塞, waiter 面
         * 到达后查实际长 (同宿主序)。只放行。 */
        if (!s->mq[idx].nmsg) {
            if (ae) return ae; /* 已过期 ETIMEDOUT */
            return ukx_mq_block(k, a0, idx, 1, a1, a2, a3, remain_ms);
        }
        for (i = 1; i < s->mq[idx].nmsg; i++)
            if (s->mq[idx].msg[i].prio > s->mq[idx].msg[best].prio)
                best = i;
        if (uk_mem_check(k, a1, s->mq[idx].msg[best].len, 2) ||
            (a3 && uk_mem_check(k, a3, 4, 2))) /* phase86 */
            return -UK_EFAULT;
        uk_mem_direct_write70(k, a1, s->mq[idx].msg[best].data,
               s->mq[idx].msg[best].len); /* phase74 */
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
            s->sem[a0].used = 0;
            /* SELinux phase84: 删组后服务 waiter 唤醒阻塞
             * semop (旧面不服务, sibling waiter 永挂) */
            uk_service_waiters(k);
            return 0;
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
                    /* SELinux phase84: 计数读入口快照同服务面 */
                    memcpy(&num, (const uint8_t *)w->iov + j * 6, 2);
                    memcpy(&op, (const uint8_t *)w->iov + j * 6 + 2, 2);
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
            /* SELinux phase84: SETVAL 后服务 waiter 唤醒
             * 阻塞 semop sibling (旧面不服务永挂, yield
             * 亦不触发服务) */
            uk_service_waiters(k);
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
            uk_service_waiters(k); /* SELinux phase84 同 SETVAL */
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
        /* SELinux phase84: sembuf 入口 copy-in 标读触
         * (零 sembuf wait-for-zero 同标, 入口 copy-in
         * phase69 口径) 并快照入 block_req.iov (192B
         * 上限内), waiter 服务读快照不重读 guest */
        uk_pg_touch_direct70(k->pg_state, k->maps, a1, a2 * 6u);
        memset(k->block_req.iov, 0, sizeof(k->block_req.iov));
        memcpy(k->block_req.iov, k->mem + a1, a2 * 6u);
        k->block_req.iovcnt = a2;
        r = ukx_sem_try(k, (int)a0, a2, p->pid,
                        (const uint8_t *)k->block_req.iov);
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
        k->fds[tfd].gen = ++k->fd_gen_ctr; /* CVE phase87 */
        if (!k->fds[tfd].gen) k->fds[tfd].gen = ++k->fd_gen_ctr;
        /* SELinux 可执行机制 phase3: SHM_EXEC (0x8000) 真
         * PROT_EXEC (旧面收 flag 却忽略, 恒 RW); 内层 mmap
         * W+X 评估 file:execmod 只放行。 */
        r = ukx_inner(k, 222, hint, s->shm[a0].size,
                      ((a2 & 0x1000u) ? 1 : 3) |
                      ((a2 & 0x8000u) ? 4 : 0), /* SHM_RDONLY|EXEC */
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
        char type[32], desc[4097]; int i, e_; /* dual-diff phase10: 局部缓冲 4097, vm_str cap 含 NUL 校验使 4095 字符合法 (KEY_MAX_DESC_SIZE=4096 含 NUL), 4096 字符仍 ENAMETOOLONG; 存储 desc[4096] 不变 (phase9 desc[4096] 只收 4094) */
        e_ = vm_str(k, a0, type, sizeof(type));
        /* dual-diff phase7: type 超 31 字节真内核 EINVAL
         * (key_get_type_from_user), 非 ENAMETOOLONG; 空 type
         * 同面 EINVAL (旧面落未知类型 ENOKEY)。NULL/空
         * description 真内核置 NULL 请类型生成 (keyctl.c),
         * user/keyring 空描述建 key 成功, 旧面 NULL 回
         * EFAULT 假拒绝; logon 空描述仍无 service: 前缀
         * EINVAL (下方既有面)。desc 超 63 字节存储上限
         * 登记未扩。 */
        if (e_ == -UK_ENAMETOOLONG) return -UK_EINVAL;
        if (e_) return e_; /* BC4: 坏指针 EFAULT 非 ENAMETOOLONG */
        if (!type[0]) return -UK_EINVAL;
        desc[0] = 0;
        if (a1) {
            e_ = vm_str(k, a1, desc, sizeof(desc));
            if (e_) return e_;
        }
        /* dual-diff phase3: 未知 key 类型真内核回 ENOKEY,
         * '.' 前缀保留类型 EPERM, logon 描述须 service: 前缀
         * 否则 EINVAL (add_key(2)); 旧面任意类型都建 key
         * 假成功。已知类型表取 Ubuntu 内核常见面。 */
        if (type[0] == '.') return -UK_EPERM;
        { static const char *const kt[] = {
              "keyring", "user", "logon", "big_key", "asymmetric",
              "dns_resolver", "rxrpc", "ceph", "cifs.spnego",
              "trusted", "encrypted", "blacklist", "pkcs7_test",
              "fscrypt", "fscrypt-provisioning", "sca", NULL };
          int known = 0;
          for (i = 0; kt[i]; i++)
              if (!strcmp(type, kt[i])) { known = 1; break; }
          if (!known) return -UKX_ENOKEY; }
        if (!strcmp(type, "logon") && !strchr(desc, ':'))
            return -UK_EINVAL;
        /* dual-diff phase6: keyring 描述 '.' 前缀保留 EPERM;
         * destringid 旧面完全忽略 (不存在 id/0/越界特殊值都
         * 建 key 假成功), 真内核 keyring 不存在回 ENOKEY
         * (add_key(2)); 特殊值 -1..-8 放行, 正 id 须已存在。
         * dest 为已有非 keyring key 的 errno 未定版登记。 */
        if (!strcmp(type, "keyring") && desc[0] == '.')
            return -UK_EPERM;
        { int32_t dest6 = (int32_t)a4;
          if (dest6 == 0 || dest6 < -8) return -UKX_ENOKEY;
          if (dest6 > 0) {
              int found6 = 0;
              for (i = 0; i < UK_NKEYS; i++)
                  if (s->keys[i].used && s->keys[i].id == dest6) {
                      found6 = 1; break; }
              if (!found6) return -UKX_ENOKEY;
              /* dual-diff phase7: dest 为已有非 keyring key
               * 真内核 key_create_or_update 验类型回
               * ENOTDIR, 旧面建 key 假成功 (phase6 登记面
               * 本轮定版)。 */
              if (strcmp(s->keys[i].type, "keyring"))
                  return -UK_ENOTDIR;
              /* dual-diff phase17: dest 为已撤销 keyring
               * 真内核 __key_link_begin 回 EKEYREVOKED,
               * 旧面建 key 假成功。校验前置于建 key,
               * 真内核建后链接失败的 key 残留面未建模
               * 登记。 */
              if (s->keys[i].revoked)
                  return -UKX_EKEYREVOKED;
          } }
        if (a3 > 32767) return -UK_EINVAL; /* dual-diff phase9: user payload 真上限 (phase8 8192) */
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
            /* dual-diff phase13: 新 key 属主=创建者 euid/egid,
             * perm 缺省 3f010000 同旧 DESCRIBE 硬编码面 */
            s->keys[i].uid13 = p->euid;
            s->keys[i].gid13 = p->egid;
            s->keys[i].perm13 = 0x3f010000u;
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
        char type[32], desc[4097]; int i, e_; /* dual-diff phase10: 局部缓冲 4097, vm_str cap 含 NUL 校验使 4095 字符合法 (KEY_MAX_DESC_SIZE=4096 含 NUL), 4096 字符仍 ENAMETOOLONG; 存储 desc[4096] 不变 (phase9 desc[4096] 只收 4094) */
        e_ = vm_str(k, a0, type, sizeof(type));
        if (!e_) e_ = vm_str(k, a1, desc, sizeof(desc));
        if (e_) return e_;
        /* dual-diff phase16: dest_keyring 旧面完全忽略
         * (不存在 serial/越界特殊值/非 keyring dest 都
         * 命中假成功回 id), 真内核 request_key_and_link
         * 先 lookup dest keyring 再搜索: 不存在/特殊值
         * <-8 回 ENOKEY, 已有非 keyring 回 ENOTDIR (同
         * add_key destringid phase6/7 口径); dest 0 不
         * 链接、特殊环 -1..-8、已有 keyring 放行。 */
        /* dual-diff phase17: dest 为已撤销 keyring 时
         * 链接步回 EKEYREVOKED (__key_link_begin), 但
         * 搜索先行: 未命中仍 ENOKEY, 命中才 EKEYREVOKED,
         * 旧面命中假成功回 id。 */
        int destrev17 = 0;
        { int32_t dest16 = (int32_t)a3;
          if (dest16 < -8) return -UKX_ENOKEY;
          if (dest16 > 0) {
              for (i = 0; i < UK_NKEYS; i++)
                  if (s->keys[i].used &&
                      s->keys[i].id == dest16) break;
              if (i == UK_NKEYS) return -UKX_ENOKEY;
              if (strcmp(s->keys[i].type, "keyring"))
                  return -UK_ENOTDIR;
              destrev17 = s->keys[i].revoked;
          } }
        for (i = 0; i < UK_NKEYS; i++)
            if (s->keys[i].used && !strcmp(s->keys[i].type, type) &&
                !strcmp(s->keys[i].desc, desc)) {
                if (s->keys[i].revoked) return -UKX_EKEYREVOKED;
                if (destrev17) return -UKX_EKEYREVOKED;
                { static const char *kp[] = { "search" };
                  uk_secore_obj_hook(k, s->keys[i].se_label, "key",
                                     kp, 1, "request_key"); }
                return s->keys[i].id;
            }
        /* dual-diff phase15: request_key 搜索未命中回
         * -ENOKEY (request_key(2): callout NULL 未找到
         * ENOKEY; callout 非 NULL 构造失败亦 ENOKEY,
         * 模型无 upcall 机制故未命中恒 ENOKEY, 负实例化
         * 临时 key 未建模登记), 旧面 -ENOENT 为真缺陷 */
        return -UKX_ENOKEY; }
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
            /* dual-diff phase11: 参数校验先行 (校验失败
             * 不决策)。GET_KEYRING_ID which 只收特殊值
             * -1..-7 (thread/process/session/user/
             * user-session/group/requestor), 其余真内核
             * EINVAL, 旧面任意 which 回 1 假成功;
             * JOIN_SESSION name 可 NULL, 非空须可读且
             * <=4095 字符 (KEY_MAX_DESC_SIZE 含 NUL),
             * 坏指针 EFAULT/超长 ENAMETOOLONG, 旧面
             * 任意 name 回 1 假成功。空名/点前缀名口径
             * 未定版登记, 模型单隐式环 id 1 不变。 */
            if (a0 == 0) {
                int32_t which11 = (int32_t)a1;
                if (which11 > -1 || which11 < -7)
                    return -UK_EINVAL;
            } else if (a1) {
                char name11[4097]; int e11;
                e11 = vm_str(k, a1, name11, sizeof(name11));
                if (e11) return e11;
            }
            const char *kp[1] = { a0 == 0 ? "search" : "create" };
            uk_secore_obj_hook(k, "", "key", kp, 1,
                               a0 == 0 ? "keyctl_get_keyring_id"
                                       : "keyctl_join_session");
            return 1; }
        case 10: { /* SEARCH(ring, type, desc, dest) */
            /* dual-diff phase11: 旧面恒 return 0 假成功
             * (找到不回 id、缺失不回 ENOKEY、参数全
             * 忽略)。真内核 keyctl(2) SEARCH: 环/目标环
             * 不存在 ENOKEY、非 keyring ENOTDIR (特殊值
             * -1..-8 与隐式环 1 放行, dest 0=不链接),
             * type/desc 坏指针 EFAULT, type 超长 EINVAL
             * 同 add_key, desc 超 4095 ENAMETOOLONG;
             * 命中回 key id, 命中已撤销 EKEYREVOKED 同
             * request_key 面, 未命中 ENOKEY。模型成员
             * 关系未跟踪: 具名 keyring 环仍扫全表登记。
             * 校验顺序环->type/desc->dest 同真内核。 */
            char type11[32], desc11[4097]; int e11, found11 = -1;
            int32_t ring11 = (int32_t)a1, dest11 = (int32_t)a4;
            if (ring11 == 0 || ring11 < -8) return -UKX_ENOKEY;
            if (ring11 > 1) {
                for (i = 0; i < UK_NKEYS; i++)
                    if (s->keys[i].used &&
                        s->keys[i].id == ring11) break;
                if (i == UK_NKEYS) return -UKX_ENOKEY;
                if (strcmp(s->keys[i].type, "keyring"))
                    return -UK_ENOTDIR;
            }
            if (!a2 || !a3) return -UK_EFAULT;
            e11 = vm_str(k, a2, type11, sizeof(type11));
            if (e11 == -UK_ENAMETOOLONG) return -UK_EINVAL;
            if (e11) return e11;
            e11 = vm_str(k, a3, desc11, sizeof(desc11));
            if (e11) return e11;
            /* dual-diff phase17: dest 已撤销 keyring 同
             * request_key 面, 搜索先行未命中 ENOKEY,
             * 命中链接步 EKEYREVOKED, 旧面命中假成功。 */
            int destrev17 = 0;
            if (dest11 < -8) return -UKX_ENOKEY;
            if (dest11 > 1) {
                for (i = 0; i < UK_NKEYS; i++)
                    if (s->keys[i].used &&
                        s->keys[i].id == dest11) break;
                if (i == UK_NKEYS) return -UKX_ENOKEY;
                if (strcmp(s->keys[i].type, "keyring"))
                    return -UK_ENOTDIR;
                destrev17 = s->keys[i].revoked;
            }
            for (i = 0; i < UK_NKEYS; i++)
                if (s->keys[i].used &&
                    !strcmp(s->keys[i].type, type11) &&
                    !strcmp(s->keys[i].desc, desc11)) {
                    found11 = i; break;
                }
            if (found11 >= 0 && !s->keys[found11].revoked &&
                destrev17)
                return -UKX_EKEYREVOKED;
            { static const char *kp[] = { "search" };
              uk_secore_obj_hook(k, found11 >= 0
                                     ? s->keys[found11].se_label
                                     : "",
                                 "key", kp, 1, "keyctl_search"); }
            if (found11 < 0) return -UKX_ENOKEY;
            if (s->keys[found11].revoked)
                return -UKX_EKEYREVOKED;
            return s->keys[found11].id; }
        case 3: /* REVOKE */
            /* dual-diff phase14: REVOKE/DESCRIBE/READ/
             * GET_SECURITY 缺失 key 旧面回 ENOENT, 真内核
             * key 查找失败 ENOKEY (同 phase11 SEARCH/
             * phase12 UPDATE/phase13 CHOWN 口径)。特殊环
             * -1..-8 与隐式环 1 无模型客体, 既有 ENOENT
             * 保留登记, 不扫入 ENOKEY 不伪造成功。 */
            for (i = 0; i < UK_NKEYS; i++)
                if (s->keys[i].used && s->keys[i].id == (int32_t)a1) {
                    static const char *kp[] = { "setattr" };
                    /* dual-diff phase18: 重复 REVOKE 已撤销
                     * key 真内核 lookup validate 回
                     * EKEYREVOKED, 旧面回 0 假成功。 */
                    if (s->keys[i].revoked)
                        return -UKX_EKEYREVOKED;
                    uk_secore_obj_hook(k, s->keys[i].se_label, "key",
                                       kp, 1, "keyctl_revoke");
                    s->keys[i].revoked = 1; return 0;
                }
            return ((int32_t)a1 >= -8 && (int32_t)a1 <= -1) ||
                   (int32_t)a1 == 1
                       ? -UK_ENOENT : -UKX_ENOKEY; /* phase14 */
        case 2: { /* UPDATE(key, payload, plen) */
            /* dual-diff phase12: 旧面恒 return 0 假成功
             * (payload 从不替换、参数全忽略)。真内核
             * keyctl(2) UPDATE: key 不存在 ENOKEY、已撤销
             * EKEYREVOKED、类型不支持更新 (keyring 及特殊
             * 环 -1..-8) EOPNOTSUPP、user payload 超
             * 32767 EINVAL (同 add_key phase9 上限口径)、
             * 坏指针 EFAULT; 合法面真替换 payload/plen
             * (READ 回读新值)。校验失败不发决策点。 */
            int32_t id12 = (int32_t)a1;
            if (id12 >= -8 && id12 <= -1) return -UKX_EOPNOTSUPP;
            for (i = 0; i < UK_NKEYS; i++)
                if (s->keys[i].used && s->keys[i].id == id12) break;
            if (i == UK_NKEYS) return -UKX_ENOKEY;
            if (s->keys[i].revoked) return -UKX_EKEYREVOKED;
            if (!strcmp(s->keys[i].type, "keyring"))
                return -UKX_EOPNOTSUPP;
            if (a3 > 32767) return -UK_EINVAL;
            if (uk_mem_check(k, a2, a3, 1)) return -UK_EFAULT;
            { static const char *kp[] = { "write" };
              uk_secore_obj_hook(k, s->keys[i].se_label, "key",
                                 kp, 1, "keyctl_update"); }
            memcpy(s->keys[i].payload, k->mem + a2, a3);
            s->keys[i].plen = a3;
            return 0; }
        case 7: case 8: case 9: { /* CLEAR/LINK/UNLINK */
            /* dual-diff phase12: 旧面恒 return 0 假成功。
             * 真内核 keyctl(2): CLEAR 环不存在 ENOKEY、
             * 非 keyring ENOTDIR; LINK/UNLINK key/环不存
             * 在 ENOKEY、环非 keyring ENOTDIR、LINK 成环
             * (自链接) EDEADLK、LINK 已撤销 key
             * EKEYREVOKED (UNLINK 已撤销仍放行)。特殊环
             * -1..-8 与隐式环 1 放行。模型成员关系未跟
             * 踪: CLEAR/UNLINK 内容移除与 UNLINK 未链接
             * ENOENT 未建模登记。校验失败不发决策点,
             * 合法面决策点同 intercept phase18。 */
            int32_t key12 = (int32_t)a1, ring12 = (int32_t)a2;
            const char *lab12 = "";
            int ki12 = -1;
            if (a0 == 7) ring12 = key12;
            if (a0 != 7 && !(key12 >= -8 && key12 <= -1)) {
                for (i = 0; i < UK_NKEYS; i++)
                    if (s->keys[i].used &&
                        s->keys[i].id == key12) break;
                if (i == UK_NKEYS) return -UKX_ENOKEY;
                ki12 = i;
                if (a0 == 8 && s->keys[i].revoked)
                    return -UKX_EKEYREVOKED;
            }
            if (!(ring12 >= -8 && ring12 <= -1) && ring12 != 1) {
                for (i = 0; i < UK_NKEYS; i++)
                    if (s->keys[i].used &&
                        s->keys[i].id == ring12) break;
                if (i == UK_NKEYS) return -UKX_ENOKEY;
                if (strcmp(s->keys[i].type, "keyring"))
                    return -UK_ENOTDIR;
                /* dual-diff phase17: LINK 入已撤销
                 * keyring 回 EKEYREVOKED
                 * (__key_link_begin), 旧面假成功;
                 * CLEAR/UNLINK 已撤销环面不钉登记。 */
                /* dual-diff phase18: CLEAR 已撤销环与
                 * UNLINK 自已撤销环同 lookup validate
                 * 回 EKEYREVOKED, 旧面回 0 假成功;
                 * UNLINK 已撤销 key 自活环仍放行
                 * (phase12 口径不变)。 */
                if (s->keys[i].revoked)
                    return -UKX_EKEYREVOKED;
                if (a0 == 7) lab12 = s->keys[i].se_label;
            }
            if (a0 == 8 && key12 == ring12 && key12 > 1)
                return -UKX_EDEADLK;
            if (ki12 >= 0) lab12 = s->keys[ki12].se_label;
            { const char *kp[1] = { a0 == 8 ? "link" : "write" };
              uk_secore_obj_hook(k, lab12, "key", kp, 1,
                                 a0 == 7 ? "keyctl_clear"
                                 : a0 == 8 ? "keyctl_link"
                                           : "keyctl_unlink"); }
            return 0; }
        case 4: case 5: { /* CHOWN/SETPERM */
            /* intercept phase18: keyctl 写/搜面此前零决策点
             * 直接 return 0。真内核 selinux_key_* 以 key
             * 标签为客体评估 key 类: UPDATE/CLEAR/UNLINK
             * write、CHOWN/SETPERM setattr、LINK link、
             * SEARCH search。统一试走最好: allow 直通不记
             * FINDING, would-deny 记 FINDING granted=1,
             * 只放行结果不变 (含 key 不存在既有 return 0
             * 面, 以空标自域评估登记, 不伪造客体)。key 类
             * 不在现行策略类表, class-absent 为预期, 补类
             * 属策略线, 未冒充直通。UPDATE/CLEAR/LINK/
             * UNLINK 参数面 dual-diff phase12 已独立校验,
             * 本面只余 CHOWN/SETPERM (dual-diff phase13
             * 已独立校验, 见下)。 */
            /* dual-diff phase13: 旧面恒 return 0 假成功
             * (缺失/0/越界 key、已撤销、SETPERM 越界
             * perm 位全接受, 属主/权限从不存储)。真内核
             * keyctl(2): CHOWN/SETPERM key 不存在
             * ENOKEY、已撤销 EKEYREVOKED、SETPERM perm
             * 超 KEY_POS/USR/GRP/OTH_ALL (0x3f3f3f3f)
             * EINVAL、CHOWN uid/gid -1 该字段不变, 合法
             * 面真存储 DESCRIBE 回读。特殊环 -1..-8 与
             * 隐式环 1 无模型客体, 接受无状态登记 (同
             * phase12 CLEAR 口径)。校验失败不发决策点,
             * 合法面决策点同 intercept phase18。非 root
             * CHOWN 他人 uid 的 EPERM 面与 gid 组员面
             * 未建模登记。 */
            const char *comm = a0 == 4 ? "keyctl_chown"
                                       : "keyctl_setperm";
            const char *kp[1] = { "setattr" };
            const char *lab = "";
            int32_t id13 = (int32_t)a1;
            int ki13 = -1;
            if (id13 == 0 || id13 < -8) return -UKX_ENOKEY;
            if (id13 > 1) {
                for (i = 0; i < UK_NKEYS; i++)
                    if (s->keys[i].used &&
                        s->keys[i].id == id13) break;
                if (i == UK_NKEYS) return -UKX_ENOKEY;
                if (s->keys[i].revoked)
                    return -UKX_EKEYREVOKED;
                ki13 = i;
                lab = s->keys[i].se_label;
            }
            if (a0 == 5 && (a2 & ~0x3f3f3f3fu))
                return -UK_EINVAL;
            uk_secore_obj_hook(k, lab, "key", kp, 1, comm);
            if (ki13 >= 0) {
                if (a0 == 4) {
                    if ((int32_t)a2 != -1)
                        s->keys[ki13].uid13 = a2;
                    if ((int32_t)a3 != -1)
                        s->keys[ki13].gid13 = a3;
                } else {
                    s->keys[ki13].perm13 = a2;
                }
            }
            return 0; }
        case 6: { /* DESCRIBE */
            for (i = 0; i < UK_NKEYS; i++)
                if (s->keys[i].used && s->keys[i].id == (int32_t)a1) {
                    static const char *kp[] = { "view" };
                    /* dual-diff phase18: DESCRIBE 已撤销
                     * key 真内核 lookup validate 回
                     * EKEYREVOKED, 旧面回描述假成功。 */
                    if (s->keys[i].revoked)
                        return -UKX_EKEYREVOKED;
                    char buf[4160]; /* dual-diff phase9: 随 desc[4096] 扩, 防截断/越读 (phase8 buf[600]) */
                    uk_secore_obj_hook(k, s->keys[i].se_label, "key",
                                       kp, 1, "keyctl_describe");
                    /* dual-diff phase13: uid/gid/perm 回读
                     * 存储值 (缺省 euid/egid/3f010000) */
                    int n = snprintf(buf, sizeof(buf),
                                     "%s;%u;%u;%08x;%s",
                                     s->keys[i].type,
                                     s->keys[i].uid13,
                                     s->keys[i].gid13,
                                     s->keys[i].perm13,
                                     s->keys[i].desc);
                    if (a3 < (uint32_t)n + 1) return n + 1;
                    return vm_write(k, a2, (const uint8_t *)buf,
                                    (uint32_t)n + 1)
                           ? -UK_EFAULT : n + 1;
                }
            return ((int32_t)a1 >= -8 && (int32_t)a1 <= -1) ||
                   (int32_t)a1 == 1
                       ? -UK_ENOENT : -UKX_ENOKEY; } /* dual-diff phase14 */
        case 16: { /* GET_SECURITY: key 标签 (本体 phase3 keycreate) */
            for (i = 0; i < UK_NKEYS; i++)
                if (s->keys[i].used && s->keys[i].id == (int32_t)a1) {
                    static const char *kp[] = { "view" };
                    /* dual-diff phase18: GET_SECURITY 已
                     * 撤销 key 同 DESCRIBE 面回
                     * EKEYREVOKED, 旧面回标签假成功。 */
                    if (s->keys[i].revoked)
                        return -UKX_EKEYREVOKED;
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
            return ((int32_t)a1 >= -8 && (int32_t)a1 <= -1) ||
                   (int32_t)a1 == 1
                       ? -UK_ENOENT : -UKX_ENOKEY; } /* dual-diff phase14 */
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
            return ((int32_t)a1 >= -8 && (int32_t)a1 <= -1) ||
                   (int32_t)a1 == 1
                       ? -UK_ENOENT : -UKX_ENOKEY; } /* dual-diff phase14 */
        default: return -UK_EINVAL;
        } }
    case 223: /* fadvise64(fd, off, len, advice) */
        if (a0 >= UK_NFD || !k->fds[a0].used) return -UK_EBADF;
        if (a3 > 8) return -UK_EINVAL;
        return 0;
    case 224: case 225: { /* swapon/swapoff: guest swap 登记 */
        char path[UK_PATH_CAP], guest63[UK_PATH_CAP];
        if (p->euid != 0) return -UK_EPERM; /* AY2/AU1 特权面 */
        if (nr == 224 && (a1 & ~0x8003u)) return -UK_EINVAL;
        if (vm_str(k, a0, path, sizeof(path)))
            return -UK_ENAMETOOLONG;
        if (nr == 224) {
            e = ukx_path_guest(k, (uint32_t)-100, a0, mpath,
                               sizeof(mpath), guest63,
                               sizeof(guest63));
            if (e) return e;
            if (uk_file_find(k, mpath) < 0) return -UK_ENOENT;
            if (s->swap_active) return -UK_EINVAL;
            snprintf(s->swap_path, sizeof(s->swap_path), "%s", path);
            s->swap_active = 1;
            uk_cap_hook(k, "sys_admin", "swapon"); /* phase13 */
            /* intercept phase63: swapon 路径遍历祖先搜索
             * 此前零 dac 决策; 成功点补并集。 */
            uk_ancestor_search_hook_link(k, guest63, NULL,
                                         "swapon", 0);
            return 0;
        }
        if (!s->swap_active || strcmp(s->swap_path, path))
            return -UK_EINVAL;
        s->swap_active = 0;
        uk_cap_hook(k, "sys_admin", "swapoff"); /* phase13 */
        /* intercept phase63: swapoff 同路径遍历补计
         * (错路径 EINVAL 上方已返回不计)。 */
        if (!ukx_path_guest(k, (uint32_t)-100, a0, mpath,
                            sizeof(mpath), guest63, sizeof(guest63)))
            uk_ancestor_search_hook_link(k, guest63, NULL,
                                         "swapoff", 0);
        return 0; }
    case 228: case 229: case 284: { /* mlock/munlock/mlock2 */
        /* SELinux 可执行机制 phase64: ONFAULT 施加于
         * 既有区, 全零区记惰性非驻留 residency=5
         * (未触面同宿主 mincore/Locked 0), 非零区保
         * 驻留 (已触页同宿主); 写零触页误记惰性、
         * 触页 fault-in 无跟踪登记。平面 mlock/
         * mlock2 无 ONFAULT populate 转驻留清 lf。 */
        int i;
        if (a1 > UK_MEM) return -UK_EINVAL;
        if (!a0 && a1) return -UK_ENOMEM; /* BV1: NULL 区未映射 */
        if (a0 > UK_MEM || a1 > UK_MEM - a0) return -UK_ENOMEM;
        if (nr == 284 && (a2 & ~1u)) return -UK_EINVAL;
        /* SELinux 可执行机制 phase57: 部分 mlock/munlock
         * 先在页对齐边界 split VMA, 只覆盖段置/清
         * locked56 (phase56 整区置/清近似销账; 非对齐
         * 起止按页扩同真内核)。split 槽满响亮 ENOMEM
         * 不半施加锁定面 (已 split 边界保留无害)。 */
        { uint32_t lo57 = a0 & ~(UK_PG - 1);
          uint32_t hi57 = a1 ? (a0 + a1 + UK_PG - 1) &
                               ~(UK_PG - 1) : lo57;
          if (lo57 < hi57 &&
              (uk_maps_split(k, lo57) ||
               uk_maps_split(k, hi57)))
              return -UK_ENOMEM;
          /* SELinux 可执行机制 phase61: 非特权超
           * RLIMIT_MEMLOCK ENOMEM 原子不锁 (新增字节只计
           * 覆盖段内未锁 VMA, 已锁重锁不重复计同宿主;
           * 跨 VMA 部分锁定面登记未建模)。 */
          if (nr != 229 && lo57 < hi57) {
              uint64_t add61 = 0; int mi61;
              for (mi61 = 0; mi61 < UK_NMAP; mi61++) {
                  uk_mmap_region *m61 = &k->maps[mi61];
                  uint32_t s61, e61;
                  if (!m61->used || !m61->len || m61->locked56)
                      continue;
                  s61 = m61->addr > lo57 ? m61->addr : lo57;
                  e61 = m61->addr + m61->len < hi57 ?
                        m61->addr + m61->len : hi57;
                  if (s61 < e61) add61 += e61 - s61;
              }
              if (uk_memlock_would_exceed(k, add61))
                  return -UK_ENOMEM;
          } }
        /* intercept phase25: mlock/mlock2 此前零决策点;
         * 真内核超 RLIMIT_MEMLOCK 需 CAP_IPC_LOCK ->
         * capability:ipc_lock (模型无 rlimit 面, 成功面
         * 统一登记); munlock 释放面不决策。统一试走
         * 最好只放行, 结果不变。 */
        if (nr != 229)
            uk_cap_hook(k, "ipc_lock",
                        nr == 284 ? "mlock2" : "mlock");
        /* SELinux 可执行机制 phase56/62: VMA locked56 面
         * 地址序走查 (phase57 已先 split 边界)。phase62
         * 未映射面: 宿主实测真空洞 mlock/munlock/mlock2
         * (含 ONFAULT) 全 ENOMEM, len=0 成功; 无
         * READ/WRITE 权限段 (PROT_NONE/EXEC 单面)
         * mlock populate 失败 ENOMEM 但锁定标志已置
         * VmLck 计入, mlock2 ONFAULT 与 munlock 对
         * PROT_NONE 成功; 跨已映射+空洞部分施加后
         * ENOMEM (已映射段已锁/已解锁同宿主)。旧面
         * 未映射亦成功为真缺陷。 */
        { uint32_t lo56 = a0 & ~(UK_PG - 1);
          uint32_t hi56 = a1 ? (a0 + a1 + UK_PG - 1) &
                               ~(UK_PG - 1) : lo56;
          uint32_t cur62 = lo56;
          while (cur62 < hi56) {
              uk_mmap_region *m62 = NULL; int mi62;
              for (mi62 = 0; mi62 < UK_NMAP; mi62++) {
                  uk_mmap_region *c62 = &k->maps[mi62];
                  if (c62->used && c62->len &&
                      c62->addr <= cur62 &&
                      cur62 < c62->addr + c62->len) {
                      m62 = c62; break;
                  }
              }
              if (!m62) return -UK_ENOMEM;
              m62->locked56 = nr != 229;
              m62->locked_onfault64 = (uint8_t)(
                  nr == 284 && (a2 & 1u));
              if (m62->locked_onfault64) {
                  uint32_t zi64; int zero64 = 1;
                  for (zi64 = 0; zi64 < m62->len; zi64++)
                      if (k->mem[m62->addr + zi64]) {
                          zero64 = 0; break;
                      }
                  if (zero64) {
                      m62->residency = 5;
                      uk_pg_touch_reset68(k->pg_state,
                                          m62, 6);
                  }
              } else if (nr != 229 && m62->residency == 5) {
                  m62->residency = 1;
                  uk_pg_touch_reset68(k->pg_state, m62, 1);
              }
              if (nr != 229 && !(nr == 284 && (a2 & 1u)) &&
                  !(m62->prot & 3u))
                  return -UK_ENOMEM;
              cur62 = m62->addr + m62->len < hi56 ?
                      m62->addr + m62->len : hi56;
          } }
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
        /* SELinux 可执行机制 phase63: MCL_ONFAULT(4)
         * 须与 CURRENT/FUTURE 同用, 零标志/未知位
         * EINVAL (宿主实测 0/4/8/-1 全 EINVAL, 2/6
         * 成功; 旧面 ~3 拒 ONFAULT 合法组合且放行 0)。 */
        if (nr == 230 && ((a0 & ~7u) || !(a0 & 3u)))
            return -UK_EINVAL;
        /* SELinux 可执行机制 phase61: CURRENT 全量新增
         * 超 RLIMIT_MEMLOCK 非特权 ENOMEM, 标志不置
         * (宿主实测失败后 mmap 不锁); FUTURE 单独恒通,
         * 超限由后续 mmap EAGAIN 执法。 */
        if (nr == 230 && (a0 & 1u)) {
            uint64_t add61 = 0; int mi61;
            for (mi61 = 0; mi61 < UK_NMAP; mi61++)
                if (k->maps[mi61].used && k->maps[mi61].len &&
                    !k->maps[mi61].locked56)
                    add61 += k->maps[mi61].len;
            if (uk_memlock_would_exceed(k, add61))
                return -UK_ENOMEM;
        }
        /* intercept phase25: mlockall 同 mlock 面
         * capability:ipc_lock; munlockall 不决策。 */
        if (nr == 230) uk_cap_hook(k, "ipc_lock", "mlockall");
        s->mlockall_flags = nr == 230 ? (int)a0 : 0;
        /* phase58: per-proc 标志单源 (mmap 面读本进程) */
        if (uk_cur_proc(k))
            uk_cur_proc(k)->mlockall58 = s->mlockall_flags;
        /* SELinux 可执行机制 phase56: CURRENT(1) 全
         * VMA 置 locked56, FUTURE(2) 标志入 kernel
         * 供 mmap 新区置位, munlockall 全清+清标志
         * (旧面只记 flags 内存面恒 0)。 */
        k->mlockall_flags56 = s->mlockall_flags;
        { int mi56;
          for (mi56 = 0; mi56 < UK_NMAP; mi56++) {
              uk_mmap_region *m56 = &k->maps[mi56];
              if (!m56->used || !m56->len) continue;
              if (nr == 231) {
                  m56->locked56 = 0;
                  m56->locked_onfault64 = 0;
              } else if (a0 & 1u) {
                  /* phase64: CURRENT|ONFAULT 置 lf,
                   * 全零区惰性非驻留; CURRENT 平面
                   * populate 清 lf 转驻留同宿主。 */
                  m56->locked56 = 1;
                  m56->locked_onfault64 =
                      (uint8_t)!!(a0 & 4u);
                  if (a0 & 4u) {
                      uint32_t zi64; int zero64 = 1;
                      for (zi64 = 0; zi64 < m56->len;
                           zi64++)
                          if (k->mem[m56->addr + zi64]) {
                              zero64 = 0; break;
                          }
                      if (zero64) {
                          m56->residency = 5;
                          uk_pg_touch_reset68(
                              k->pg_state, m56, 6);
                      }
                  } else if (m56->residency == 5) {
                      m56->residency = 1;
                      uk_pg_touch_reset68(k->pg_state,
                                          m56, 1);
                  }
              }
          } }
        return 0;
    case 232: { /* mincore(addr, len, vec): 驻留页回 1 */
        /* SELinux 可执行机制 phase52: 逐页查 region
         * 驻留账 (DONTNEED 非驻留回 0, POPULATE/COLD/
         * PAGEOUT/缺省回 1); 无 region 页缺省旧面 1,
         * fresh 未触页/fault-in 无跟踪登记。 */
        uint32_t pages = (a1 + 4095) / 4096, pg52;
        if (!a1) return -UK_EINVAL;
        if (!a0 || a0 > UK_MEM || a1 > UK_MEM - a0)
            return -UK_ENOMEM; /* BV1 */
        if (uk_mem_check(k, a2, pages, 2)) return -UK_EFAULT;
        for (pg52 = 0; pg52 < pages; pg52++) {
            uint32_t pa65 = (a0 & ~(UK_PG - 1)) +
                            pg52 * UK_PG;
            uk_mmap_region *r52 = uk_region_at(k, pa65);
            /* phase65/66: 惰性区 (5) 与 DONTNEED 非驻留
             * 区 (2) 触页 (非零页) 回 1, 未触回 0 同
             * 宿主 fault-in。phase67: FREE 区 (6) 同。 */
            k->mem[a2 + pg52] =
                (r52 && (r52->residency == 2 ||
                         r52->residency == 5 ||
                         r52->residency == 6)) ?
                    (uint8_t)uk_lazy_page_touched65(
                        k, r52, pa65) : 1;
        }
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
          uk_pg_touch_direct70(k->pg_state, k->maps, a0, len);
          if (src < f->len) {
              n = f->len - src; if (n > len) n = len;
              uk_mem_direct_write70(k, a0, f->data + src, n); /* phase74 */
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
            /* SELinux phase75: nodemask 清零跨页标写触 */
            uk_pg_touch_direct70(k->pg_state, k->maps, a1, bytes);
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
                /* SELinux phase75: status 全零标写触 */
                uk_pg_touch_direct70(k->pg_state, k->maps,
                                     a4, a1 * 4u);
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
         * REPORT_TARGET_FID0x1000: FID 面未建模确定 EINVAL。
         * intercept phase112: class 位 4 CONTENT/8 PRE_CONTENT
         * 此前被 ~0x1f03 误拒, 内容组建不出 perm 面恒死;
         * 双位 12 非法 class EINVAL。UNLIMITED/AUDIT/PIDFD
         * 面未建模维持 EINVAL 登记。 */
        if (a0 & ~0x1f0fu) return -UK_EINVAL;
        if ((a0 & 0xcu) == 0xcu) return -UK_EINVAL;
        if (a0 & 0x1e00u) return -UK_EINVAL;
        if (a1 & ~0x80803u) return -UK_EINVAL;
        if (uk_file_max_reached(k)) return -UK_ENFILE; /* phase12 */
        if (!uk_fd_room(k, 1)) return -UK_EMFILE; /* phase13 */
        /* CVE phase101: closed101 组 perm 未消费不复用
         * (opener 消费/进程退出清槽后才可复用)。 */
        for (i = 0; i < UK_NFAN; i++) {
            int m101, pend101 = 0;
            if (s->fan[i].used) continue;
            if (s->fan[i].closed101)
                for (m101 = 0; m101 < 16; m101++)
                    if (s->fan[i].perm[m101].used)
                        pend101 = 1;
            if (!pend101) break;
        }
        if (i == UK_NFAN) return -UK_ENOSPC;
        uk_cap_hook(k, "sys_admin", "fanotify_init"); /* phase14 */
        { int m; for (m = 0; m < UK_NMARK; m++) {
              ukx_child_free(&s->fan[i].mark[m].child, &s->fan[i].mark[m].child_cap);
              free(s->fan[i].mark[m].all121); } } /* intercept phase121 */
        memset(&s->fan[i], 0, sizeof(s->fan[i]));
        s->fan[i].used = 1; s->fan[i].ref = 1;
        s->fan[i].flags = a0; s->fan[i].event_flags = a1;
        return ukx_alloc_fd_kind(k, UK_FD_FANOTIFY, i,
                                 (a0 & 2) ? 0x800u : 0); }
    case 263: { /* fanotify_mark(fd,flags,mask,dirfd,path) */
        int idx, m; int32_t fi; uint64_t mask;
        char guest57[UK_PATH_CAP], orig95[UK_PATH_CAP];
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
                free(s->fan[idx].mark[m].all121); /* intercept phase121 */
                s->fan[idx].mark[m].all121 = NULL;
                s->fan[idx].mark[m].nall121 = 0;
                s->fan[idx].mark[m].all_cap121 = 0;
            }
            return 0;
        }
        /* intercept phase112: permission 事件 (OPEN_PERM
         * 0x10000 ACCESS_PERM0x20000 OPEN_EXEC_PERM0x40000)
         * 仅 CONTENT/PRE_CONTENT 组可 ADD, NOTIF 组
         * EINVAL 同真内核; REMOVE/FLUSH 不受 class 门。
         * perm 事件投递/阻塞 deny 未建登记, 不冒充拦截,
         * 决策面 watch_with_perm 同步接 (下)。 */
        if ((mask & 0x70000ull) && (a1 & 1u) &&
            !(s->fan[idx].flags & 0xcu)) return -UK_EINVAL;
        /* phase23: 放行 FAN_ONDIR/FAN_EVENT_ON_CHILD 位
         * (此前校验拒, IGNORE 语义无从表达);
         * phase24: 放行 FAN_ATTRIB 位 (0x4, 此前扫描面
         * 已生成却被校验拒订阅)。 */
        /* intercept phase112: perm 位 16-18 入允许集 */
        if (mask & ~0x4807ffffull) return -UK_EINVAL;
        /* fuzz phase4: pathname=NULL 时标记 dirfd 本体 (man
         * 口径), 此前 vm_str(NULL) 恒 EFAULT; AT_FDCWD+NULL
         * 无目标 EINVAL, 坏 dirfd EBADF (ukx_fd_path)。
         * ONLYDIR 认 fd 本体目录性。只放行, 写/读/删保留。 */
        if (!a4) {
            if (a3 == (uint32_t)-100) return -UK_EINVAL;
            e = ukx_fd_path(k, a3, mpath, sizeof(mpath));
            if (e) return e;
            if ((a1 & 8u) && !ukx_path_is_dir(k, mpath))
                return -UK_ENOTDIR;
            snprintf(guest57, sizeof(guest57), "%s", mpath);
            snprintf(orig95, sizeof(orig95), "%s", guest57);
            fi = uk_file_find(k, mpath);
            goto fan_mark_have_path;
        }
        e = ukx_path_guest(k, a3, a4, mpath, sizeof(mpath),
                           guest57, sizeof(guest57));
        if (e) return e;
        snprintf(orig95, sizeof(orig95), "%s", guest57);
        /* intercept phase95: 尾形须目录 + 跟随悬空
         * ENOENT/ONLYDIR 认展开目标 (同 inotify 单源;
         * FAN_MARK_DONT_FOLLOW 认链接本体)。旧面尾形/
         * 悬空假成功造 mark。失败不决策, 只放行。 */
        { char raw95[UK_PATH_CAP], exp95[UK_PATH_CAP]; int e95;
          { int e_ = vm_str(k, a4, raw95, sizeof(raw95));
            if (e_) return e_; }
          e95 = uk_trail_dir_check92(k, a3, raw95, guest57, 0,
                                     exp95, sizeof(exp95));
          if (e95 < 0) return e95;
          if (e95 == 1) {
              snprintf(guest57, sizeof(guest57), "%s", exp95);
              uk_memfs_path(k, guest57, mpath, sizeof(mpath));
          }
          e95 = ukx_watch_target95(k, guest57, !!(a1 & 4u),
                                   !!(a1 & 8u), exp95,
                                   sizeof(exp95));
          if (e95) return e95;
          snprintf(guest57, sizeof(guest57), "%s", exp95);
          uk_memfs_path(k, guest57, mpath, sizeof(mpath)); }
        fi = uk_file_find(k, mpath);
      fan_mark_have_path:;
        /* intercept phase151: mark 登记时 gen 别名
         * 规范化 (self 在标记进程解析, 子进程 own
         * self 不误命中父 mark; REMOVE 同进程同
         * 规范形命中原槽)。 */
        { char canon151[UK_PATH_CAP];
          uk_gen_canon151(k, mpath, canon151,
                          sizeof(canon151));
          snprintf(mpath, sizeof(mpath), "%s", canon151); }
        /* intercept phase119: mark 槽键 = 路径+类别
         * (inode0/MOUNT0x10/FILESYSTEM0x100, 同设为
         * 0x110 自成一类)。旧面只比路径, 同路径三类
         * 合并一槽共 mask, REMOVE 一类清另类同位
         * (真内核三类 mark 独立)。类别存
         * mark_flags116, 建槽即定 (下)。只放行不变。 */
        for (m = 0; m < UK_NMARK; m++)
            if (s->fan[idx].mark[m].used &&
                s->fan[idx].mark[m].mark_flags116 ==
                    (a1 & 0x110u) &&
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
            else
                /* intercept phase119: 类别为槽键不可变,
                 * REMOVE 只清本类 mask 不动类别位
                 * (旧面清位使 mount 槽变 inode 类)。 */
                s->fan[idx].mark[m].mask &= ~mask;
            if (a1 & 0x400u) s->fan[idx].mark[m].ignored_new = 1;
            if (a1 & 0x40u) /* REMOVE SURV 面 phase22 */
                s->fan[idx].mark[m].ignored_surv = 0;
            if (!s->fan[idx].mark[m].mask &&
                !s->fan[idx].mark[m].ignored_mask) {
                s->fan[idx].mark[m].used = 0;
                s->fan[idx].mark[m].nchild = 0;
                ukx_child_free(&s->fan[idx].mark[m].child, &s->fan[idx].mark[m].child_cap);
                free(s->fan[idx].mark[m].all121); /* intercept phase121 */
                s->fan[idx].mark[m].all121 = NULL;
                s->fan[idx].mark[m].nall121 = 0;
                s->fan[idx].mark[m].all_cap121 = 0;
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
         * FLUSH 真内核不经钩子维持不决策; intercept
         * phase112 permission mask 加 watch_with_perm
         * 同评。校验全过生效前评估, 只放行。 */
        { char lab[128]; const char *wp[3]; int nw = 0;
          uk_secore_label_for_mpath(k, mpath, lab, sizeof(lab));
          if (a1 & 0x100u) { /* FAN_MARK_FILESYSTEM */
              const char *fw[1] = { "watch" };
              wp[nw++] = "watch_sb";
              if (mask & 0x11ull) wp[nw++] = "watch_reads";
              if (mask & 0x70000ull) wp[nw++] = "watch_with_perm";
              uk_secore_obj_hook(k, lab, "file", wp, nw,
                                 "fanotify_mark");
              uk_secore_obj_hook(k, "", "filesystem", fw, 1,
                                 "fanotify_mark");
          } else if (a1 & 0x10u) { /* FAN_MARK_MOUNT */
              wp[nw++] = "watch_mount";
              if (mask & 0x11ull) wp[nw++] = "watch_reads";
              if (mask & 0x70000ull) wp[nw++] = "watch_with_perm";
              uk_secore_obj_hook(k, lab, "file", wp, nw,
                                 "fanotify_mark");
          } else {
              wp[nw++] = "watch";
              if (mask & 0x11ull) wp[nw++] = "watch_reads";
              if (mask & 0x70000ull) wp[nw++] = "watch_with_perm";
              uk_secore_obj_hook(k, lab,
                  ukx_path_is_dir(k, mpath) ? "dir" : "file",
                  wp, nw, "fanotify_mark");
          } }
        /* intercept phase57: ADD lookup 祖先搜索 x 靠 cap
         * 放行此前零 capability 决策 (SELinux watch 面
         * 已有)。成功面 (已有 mark/新槽可分配) 补链接
         * 链+展开目标+暂存原路径并集 dac_read_search;
         * FAN_MARK_DONT_FOLLOW 不跟随最终链接只记链接
         * 侧; REMOVE/FLUSH 不决策维持 phase29 口径;
         * ENOSPC/校验失败不决策。只放行结果不变。 */
        { int avail57 = m < UK_NMARK, mm57;
          if (!avail57)
              for (mm57 = 0; mm57 < UK_NMARK; mm57++)
                  if (!s->fan[idx].mark[mm57].used) avail57 = 1;
          if (avail57) {
              if (a1 & 4u)
                  uk_ancestor_search_hook(k, orig95,
                      "fanotify_mark", 0, 0);
              else
                  uk_ancestor_search_hook_link(k, orig95, NULL,
                      "fanotify_mark", 0);
          } }
        if (m == UK_NMARK) {
            for (m = 0; m < UK_NMARK; m++)
                if (!s->fan[idx].mark[m].used) break;
            if (m == UK_NMARK) return -UK_ENOSPC;
            memset(&s->fan[idx].mark[m], 0,
                   sizeof(s->fan[idx].mark[m]));
            s->fan[idx].mark[m].used = 1;
            /* intercept phase119: 建槽即定类别键,
             * IGNORED_MASK/IGNORE 首建同槽不另分。 */
            s->fan[idx].mark[m].mark_flags116 = a1 & 0x110u;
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
            /* intercept phase121: mount/fs 建槽取全 fs
             * 快照, 既存文件不报 CREATE。 */
            if (s->fan[idx].mark[m].mark_flags116 & 0x110u)
                s->fan[idx].mark[m].nall121 =
                    ukx_fan_all_collect121(k,
                        &s->fan[idx].mark[m].all121,
                        &s->fan[idx].mark[m].all_cap121);
        }
        if (a1 & 0x420u) /* IGNORED_MASK / IGNORE phase23 */
            s->fan[idx].mark[m].ignored_mask |= mask;
        else {
            s->fan[idx].mark[m].mask |= mask;
            /* intercept phase116: ADD 存 MOUNT/
             * FILESYSTEM 面供 perm 匹配区分。 */
            s->fan[idx].mark[m].mark_flags116 |= a1 & 0x110u;
        }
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
        char orig56[UK_PATH_CAP];
        uint8_t hdr[8]; uint32_t cap, need, plen, gen = 0, i, sum;
        int32_t fi;
        if (a4 & ~0x1400u) return -UK_EINVAL;
        /* intercept phase90: AT_EMPTY_PATH 非空路径按路径面,
         * 仅空路径取 dirfd 本体 (同 statx 宿主口径)。 */
        { int e_ = vm_str(k, a1, raw, sizeof(raw)); if (e_) return e_; }
        if ((a4 & 0x1000u) && !raw[0] && a0 < UK_NFD &&
            k->fds[a0].used) {
            e = ukx_fd_path(k, a0, guest, sizeof(guest));
            if (e) return e;
        } else {
            e = uk_resolve_path(k, a0, raw, guest, sizeof(guest));
            if (e) return e;
        }
        /* intercept phase56: FOLLOW 前捕获原 guest 形,
         * 私有中间链接祖先展开/跟随后消失面并集补计。 */
        snprintf(orig56, sizeof(orig56), "%s", guest);
        /* intercept phase95: 尾形须目录 (宿主实测文件/
         * 链接到文件/ ENOTDIR、悬空/缺失/ ENOENT 含
         * 无 FOLLOW 形、目录/照常 handle 认展开目录)。
         * 旧面尾形假成功发 handle。EMPTY_PATH 空形
         * raw 空无尾形不触发。失败不决策, 只放行。 */
        { char exp95[UK_PATH_CAP];
          int e95 = uk_trail_dir_check92(k, a0, raw, guest, 0,
                                         exp95, sizeof(exp95));
          if (e95 < 0) return e95;
          if (e95 == 1)
              snprintf(guest, sizeof(guest), "%s", exp95); }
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
        /* intercept phase56: lookup 成功面祖先搜索 x 靠
         * cap 放行此前零 capability 决策 (SELinux 面已
         * 有)。原路径+跟随目标+暂存原路径并集补
         * dac_read_search, EOVERFLOW 前同 lookup 点;
         * EMPTY_PATH fd 面无路径遍历不计。只放行。 */
        if (!((a4 & 0x1000u) && !raw[0] && a0 < UK_NFD &&
              k->fds[a0].used)) /* intercept phase90 非空计遍历 */
            uk_ancestor_search_hook_link(k, orig56, guest,
                                         "name_to_handle_at", 0);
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
        /* intercept phase126: handle 链接本体面。真内核
         * do_handle_open 直达 do_dentry_open, may_open
         * 对链接 inode 恒 ELOOP (O_PATH 除外取链接
         * 本身), 且先行失败不生成 OPEN_PERM; 旧面
         * 合成 openat 跟随到目标成功且标记目标误
         * 生成事件。memfs 链接与下层链接同判。
         * O_CREAT|O_EXCL handle 面 lookup 不发生,
         * 真面忽略成功 (事件保留 DENY 钉版 phase125,
         * ALLOW 后旧合成 openat EEXIST 分叉); 内层
         * 剥两旗, O_TRUNC 等其余旗保留。只放行。 */
        { int link126 = fi >= 0 &&
                (k->files[fi].mode & 0170000u) == 0120000u;
          if (!link126 && fi < 0 &&
              !uk_persist_whiteouted(k, mpath)) {
              char host126[512]; struct stat lst126;
              if (uk_host_resolve(k, guest, host126,
                                  sizeof(host126), 0) == 0 &&
                  lstat(host126, &lst126) == 0 &&
                  S_ISLNK(lst126.st_mode))
                  link126 = 1; /* intercept phase126 下层链接 */
          }
          if (link126 && !(a2 & UK_O_PATH)) return -UK_ELOOP;
          /* intercept phase128: handle 本身指链接 inode,
           * O_PATH 取链接本身 (真面不经 lookup 跟随);
           * 旧合成 openat O_PATH 单独跟随目标, fd 身份
           * 为目标非链接 (fstat 分叉)。内层补 NOFOLLOW
           * 取链接本体, O_DIRECTORY 同面 ENOTDIR,
           * OPEN_PERM 钩子 O_PATH 不生成不变。只放行。 */
          if (link126) a2 |= UK_O_NOFOLLOW; }
        snprintf(k->oa2_override, sizeof(k->oa2_override), "%s", guest);
        k->oa2_override_valid = 1;
        uk_fan_perm_handle124++; /* intercept phase124 */
        r = ukx_inner(k, 56, (uint32_t)-100, 0,
                      a2 & ~0xc0u, 0, 0, 0); /* phase126 */
        uk_fan_perm_handle124--;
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
              if (nr == 270)
                  uk_mem_direct_write70(k, (uint32_t)la,
                                        remote + ra, (uint32_t)n);
              else { /* phase74: writev 按目标 mm 标记 */
                  memcpy(remote + ra, k->mem + la, (size_t)n);
                  if (q->pid == p->pid)
                      uk_pg_touch_direct70(k->pg_state, k->maps,
                                           (uint32_t)ra, (uint32_t)n);
                  else
                      uk_pg_touch_direct70(q->mm_pg, q->mm_maps,
                                           (uint32_t)ra, (uint32_t)n);
              }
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
            /* CVE phase26: 模式互斥, 已有适用 filter/strict
             * (自装/继承/组槽) 再装 strict 回 EINVAL 且
             * 模式不变 (宿主实测 filter 后 strict EINVAL
             * mode 仍 2)。旧面接受后 filter 被跳过。 */
            if (uk_extra_seccomp_mode(k, p->pid,
                    uk_tls_tid ? uk_tls_tid : p->pid))
                return -UK_EINVAL;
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
            if (!uk_nnp_get(k, p, uk_tls_tid) &&
                !uk_has_cap(p, 21)) /* CVE phase31 本线程 NNP 门 */
                return -UK_EACCES; /* guest phase25 CAP_SYS_ADMIN */
            /* CVE phase26: strict 下装 filter 互斥 EINVAL
             * (guest 直达面 seccomp 号已在入口被 strict
             * 杀, 此为内部载体防御, 不放宽自限)。 */
            if (uk_extra_seccomp_mode(k, p->pid,
                    uk_tls_tid ? uk_tls_tid : p->pid) == 1)
                return -UK_EINVAL;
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
            /* guest phase33: MFD_EXEC(0x10) 合法 (旧面
             * ~0xf 误拒), EXEC|NOEXEC_SEAL 同置与未知
             * 位 EINVAL (宿主实测)。HUGETLB 形维持旧
             * 接受口径登记 (无大页后备不冒充)。 */
            if ((a1 & ~0x1fu) || (a1 & 0x18u) == 0x18u)
                return -UK_EINVAL;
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
        /* guest phase33: mode/seals 同宿主实测——
         * NOEXEC_SEAL mode 0666+seals F_SEAL_EXEC
         * (隐含可加 seal), 默认/EXEC mode 0777,
         * 无 ALLOW_SEALING seals F_SEAL_SEAL,
         * ALLOW_SEALING seals 0; memfd_secret 维持
         * 0600+F_SEAL_SEAL。旧面恒 0600 无 seal。 */
        k->files[fi].is_memfd = 1;
        if (nr == 279 && (a1 & 0x8u)) {
            k->files[fi].mode = 0100666u;
            k->files[fi].seals = 0x20u;
        } else if (nr == 279) {
            k->files[fi].mode = 0100777u;
            k->files[fi].seals = (a1 & 0x2u) ? 0 : 1u;
        } else {
            k->files[fi].mode = 0100600u;
            k->files[fi].seals = 1u;
        }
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
        k->fds[fd].gen = ++k->fd_gen_ctr; /* CVE phase87 memfd */
        if (!k->fds[fd].gen) k->fds[fd].gen = ++k->fd_gen_ctr;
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
         * 校验失败 (EBADF/ESRCH/EINVAL/EFAULT) 不决策。
         * intercept phase60: landlock scoped SIGNAL 同接
         * 此面, 校验后、SELinux 决策前, 域外 EPERM
         * 不记 FINDING 不投递, 同 kill 次序。 */
        { int le = uk_landlock_signal_check(k, q);
          if (le) return le; }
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
        uk_fd_link_times_clear(&k->fds[fd]); /* rwd phase21 pidfd_getfd */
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
        int i; char guest63[UK_PATH_CAP]; int empty101 = 0;
        /* CLONE1|AT_SYMLINK_NOFOLLOW100|AT_NO_AUTOMOUNT800|
         * AT_EMPTY_PATH1000|OPEN_TREE_CLOEXEC 02000000 (BT2) */
        if (a2 & ~0x81911u) return -UK_EINVAL;
        if ((int32_t)a0 != -100 && (a0 >= UK_NFD || !k->fds[a0].used))
            return -UK_EBADF;
        /* intercept phase101: AT_EMPTY_PATH 空形取 dirfd
         * 本体 (宿主实测目录/文件均可, AT_FDCWD 取 cwd),
         * 非空+EMPTY 按路径面, 空无 EMPTY ENOENT (旧面
         * 空形恒 ENOENT 标志被忽略)。只放行。 */
        { char raw101[UK_PATH_CAP];
          int e_ = vm_str(k, a1, raw101, sizeof(raw101));
          if (e_) return e_;
          if ((a2 & 0x1000u) && !raw101[0]) {
              empty101 = 1;
              if ((int32_t)a0 == -100) {
                  e = uk_resolve_path(k, a0, ".", guest63,
                                      sizeof(guest63));
                  if (e) return e;
                  uk_memfs_path(k, guest63, mpath, sizeof(mpath));
              } else {
                  e = ukx_fd_path(k, a0, mpath, sizeof(mpath));
                  if (e) return e;
                  snprintf(guest63, sizeof(guest63), "%s", mpath);
              }
          } else {
              e = ukx_path_guest(k, a0, a1, mpath, sizeof(mpath),
                                 guest63, sizeof(guest63));
              if (e) return e;
          } }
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
        /* intercept phase63: open_tree 路径遍历祖先搜索
         * 此前零 dac 决策; follow 补链接链并集, NOFOLLOW
         * (0x100) 只记链接侧+暂存原路径, EMPTY_PATH fd
         * 形无遍历不计。校验全过评估只放行。 */
        if (!empty101) { /* intercept phase101 非空计遍历 */
            if (a2 & 0x100u)
                uk_ancestor_search_hook(k, guest63, "open_tree",
                                        0, 0);
            else
                uk_ancestor_search_hook_link(k, guest63, NULL,
                                             "open_tree", 0);
        }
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
        char target[UK_PATH_CAP], guest63[UK_PATH_CAP],
             tguest63[UK_PATH_CAP];
        int fempty102 = 0, tempty102 = 0;
        if ((int32_t)a0 >= 0 && a0 < UK_NFD && k->fds[a0].used &&
            k->fds[a0].kind == UK_FD_MOUNTAPI && !a1) {
            /* fsmount fd 形态: 登记 guest mount 视图 */
            e = ukx_path_guest(k, a2, a3, target, sizeof(target),
                               tguest63, sizeof(tguest63));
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
            /* intercept phase63: fsmount 形目标路径遍历
             * 祖先搜索此前零 dac 决策; 成功点补并集。 */
            uk_ancestor_search_hook_link(k, tguest63, NULL,
                                         "move_mount", 0);
            return 0;
        }
        /* BT2: 坏 dirfd 是 EBADF 非 ENOENT; flags 校验 */
        if (a4 & ~0x377u) return -UK_EINVAL; /* MOVE_MOUNT_* 已知位 */
        if ((int32_t)a0 != -100 && (a0 >= UK_NFD || !k->fds[a0].used))
            return -UK_EBADF;
        if ((int32_t)a2 != -100 && (a2 >= UK_NFD || !k->fds[a2].used))
            return -UK_EBADF;
        /* intercept phase102: MOVE_MOUNT_F_EMPTY_PATH(4)/
         * T_EMPTY_PATH(0x40) 空形取 dirfd 本体/AT_FDCWD
         * 取 cwd (宿主 userns 实测同 open_tree 口径);
         * 空无标志 ENOENT、NULL EFAULT 不变。 */
        { char raw102[UK_PATH_CAP];
          int e_ = vm_str(k, a1, raw102, sizeof(raw102));
          if (e_) return e_;
          if ((a4 & 4u) && !raw102[0]) {
              fempty102 = 1;
              if ((int32_t)a0 == -100) {
                  e = uk_resolve_path(k, a0, ".", guest63,
                                      sizeof(guest63));
                  if (e) return e;
                  uk_memfs_path(k, guest63, mpath, sizeof(mpath));
              } else {
                  e = ukx_fd_path(k, a0, mpath, sizeof(mpath));
                  if (e) return e;
                  snprintf(guest63, sizeof(guest63), "%s", mpath);
              }
          } else {
              e = ukx_path_guest(k, a0, a1, mpath, sizeof(mpath),
                                 guest63, sizeof(guest63));
              if (e) return e;
          }
          e_ = vm_str(k, a3, raw102, sizeof(raw102));
          if (e_) return e_;
          if ((a4 & 0x40u) && !raw102[0]) {
              tempty102 = 1;
              if ((int32_t)a2 == -100) {
                  e = uk_resolve_path(k, a2, ".", tguest63,
                                      sizeof(tguest63));
                  if (e) return e;
                  uk_memfs_path(k, tguest63, target, sizeof(target));
              } else {
                  e = ukx_fd_path(k, a2, target, sizeof(target));
                  if (e) return e;
                  snprintf(tguest63, sizeof(tguest63), "%s", target);
              }
          } else {
              e = ukx_path_guest(k, a2, a3, target, sizeof(target),
                                 tguest63, sizeof(tguest63));
              if (e) return e;
          }
        }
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
        /* intercept phase63: move_mount 双路径遍历祖先
         * 搜索此前零 dac 决策; 源/目标各补链接链并集
         * (暂存四槽双路径匹配, 同祖先跨路径各记一笔
         * 同 renameat 口径)。失败上方已返回不计。 */
        /* intercept phase102 空形无遍历不计祖先 */
        if (!fempty102)
            uk_ancestor_search_hook_link(k, guest63, NULL,
                                         "move_mount", 0);
        if (!tempty102 && strcmp(tguest63, guest63))
            uk_ancestor_search_hook_link(k, tguest63, NULL,
                                         "move_mount", 0);
        return 0; }
    case 433: { /* fspick(dirfd, path, flags) */
        int i; char guest63[UK_PATH_CAP]; int empty101 = 0;
        if (a2 & ~0xfu) return -UK_EINVAL; /* CLOEXEC|NOFOLLOW|NO_AUTOMOUNT|EMPTY_PATH */
        if ((int32_t)a0 != -100 && (a0 >= UK_NFD || !k->fds[a0].used))
            return -UK_EBADF;
        /* intercept phase101: FSPICK_EMPTY_PATH(8) 空形取
         * dirfd 本体/AT_FDCWD 取 cwd (同 open_tree 口径;
         * 宿主仅挂载点成功, 本模型存在面口径不变)。 */
        { char raw101[UK_PATH_CAP];
          int e_ = vm_str(k, a1, raw101, sizeof(raw101));
          if (e_) return e_;
          if ((a2 & 8u) && !raw101[0]) {
              empty101 = 1;
              if ((int32_t)a0 == -100) {
                  e = uk_resolve_path(k, a0, ".", guest63,
                                      sizeof(guest63));
                  if (e) return e;
                  uk_memfs_path(k, guest63, mpath, sizeof(mpath));
              } else {
                  e = ukx_fd_path(k, a0, mpath, sizeof(mpath));
                  if (e) return e;
                  snprintf(guest63, sizeof(guest63), "%s", mpath);
              }
          } else {
              e = ukx_path_guest(k, a0, a1, mpath, sizeof(mpath),
                                 guest63, sizeof(guest63));
              if (e) return e;
          } }
        if (uk_file_find(k, mpath) < 0 &&
            !uk_persist_lower_exists(k, mpath) &&
            !uk_is_dir_guest(k, mpath)) return -UK_ENOENT;
        if (uk_mountapi_denied(p)) return -UK_EPERM; /* guest phase26 */
        uk_cap_hook(k, "sys_admin", "fspick"); /* intercept phase17 */
        /* intercept phase63: fspick 同 open_tree 路径遍历
         * 祖先搜索补计; NOFOLLOW (2) 只记链接侧,
         * EMPTY_PATH (8) fd 形无遍历不计。 */
        if (!empty101) { /* intercept phase101 非空计遍历 */
            if (a2 & 2u)
                uk_ancestor_search_hook(k, guest63, "fspick", 0, 0);
            else
                uk_ancestor_search_hook_link(k, guest63, NULL,
                                             "fspick", 0);
        }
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
    case 442: { /* mount_setattr(dfd, path, flags, attr, size) */
        char guest63[UK_PATH_CAP]; int empty102 = 0;
        /* intercept phase102: 此前只查 size>32 全接受
         * (坏 fd/NULL/不存在/空无标志/size<32/坏 flags
         * 皆假成功)。宿主实测: size<32 (VER0) EINVAL、
         * flags 只 AT_SYMLINK_NOFOLLOW|NO_AUTOMOUNT|
         * EMPTY_PATH|RECURSIVE、坏 fd EBADF、空+
         * AT_EMPTY_PATH 取 dirfd 本体/cwd、空无标志与
         * 不存在 ENOENT、NULL EFAULT。同口径校验,
         * 只放行结果不变。 */
        if (a4 < 32 || a4 > 32) return -UK_EINVAL;
        if (a2 & ~0x9900u) return -UK_EINVAL;
        if ((int32_t)a0 != -100 && (a0 >= UK_NFD || !k->fds[a0].used))
            return -UK_EBADF;
        if (uk_mem_check(k, a3, a4, 1)) return -UK_EFAULT;
        { /* intercept phase103: attr 内容面 (候选 4)。
           * 宿主 userns+mount ns tmpfs 实测钉版: set 已知位
           * RDONLY|NOSUID|NODEV|NOEXEC|_ATIME(0x70)|
           * NODIRATIME|IDMAP|NOSYMFOLLOW, clr 同减 IDMAP
           * (clr IDMAP EINVAL), 未知位 EINVAL; atime 面
           * (set|clr)&0x70 非零须 clr&0x70==0x70 且
           * set&0x70 in {0,NOATIME,STRICTATIME}, 否则
           * EINVAL (单 set noatime 亦拒); propagation 须
           * 0 或 UNBINDABLE|PRIVATE|SLAVE|SHARED 恰一,
           * MS_REC/双位/杂位 EINVAL; IDMAP set 须
           * userns_fd 非零 (0 EINVAL)、坏 fd EBADF, 已
           * 挂载面有效 fd 亦 EINVAL (idmap 只许 detached,
           * 本模型无 detached 挂载不假成功); 无 IDMAP 时
           * userns_fd 忽略。attr 校验先于路径存在面。
           * 只放行结果不变, 校验全过照旧成功。 */
          uint64_t at103[4]; memcpy(at103, k->mem + a3, 32);
          if (at103[0] & ~0x3000ffull) return -UK_EINVAL;
          if (at103[1] & ~0x2000ffull) return -UK_EINVAL;
          if (((at103[0] | at103[1]) & 0x70ull) &&
              ((at103[1] & 0x70ull) != 0x70ull ||
               ((at103[0] & 0x70ull) != 0 &&
                (at103[0] & 0x70ull) != 0x10ull &&
                (at103[0] & 0x70ull) != 0x20ull)))
              return -UK_EINVAL;
          if (at103[2] && at103[2] != (1ull << 17) &&
              at103[2] != (1ull << 18) && at103[2] != (1ull << 19) &&
              at103[2] != (1ull << 20)) return -UK_EINVAL;
          if (at103[0] & 0x100000ull) {
              if (!at103[3]) return -UK_EINVAL;
              if (at103[3] >= UK_NFD || !k->fds[at103[3]].used)
                  return -UK_EBADF;
              return -UK_EINVAL; } }
        { char raw102[UK_PATH_CAP];
          int e_ = vm_str(k, a1, raw102, sizeof(raw102));
          if (e_) return e_;
          if ((a2 & 0x1000u) && !raw102[0]) {
              empty102 = 1;
              if ((int32_t)a0 == -100) {
                  e = uk_resolve_path(k, a0, ".", guest63,
                                      sizeof(guest63));
                  if (e) return e;
                  uk_memfs_path(k, guest63, mpath, sizeof(mpath));
              } else {
                  e = ukx_fd_path(k, a0, mpath, sizeof(mpath));
                  if (e) return e;
                  snprintf(guest63, sizeof(guest63), "%s", mpath);
              }
          } else {
              e = ukx_path_guest(k, a0, a1, mpath, sizeof(mpath),
                                 guest63, sizeof(guest63));
              if (e) return e;
          } }
        if (uk_file_find(k, mpath) < 0 &&
            !uk_persist_lower_exists(k, mpath) &&
            !uk_is_dir_guest(k, mpath)) return -UK_ENOENT;
        if (uk_mountapi_denied(p)) return -UK_EPERM; /* guest phase26 */
        /* intercept phase102 非空计祖先遍历, 空形不计 */
        if (!empty102)
            uk_ancestor_search_hook_link(k, guest63, NULL,
                                         "mount_setattr", 0);
        /* intercept phase31: mount_setattr 此前只有
         * capability。改挂载属性真内核经 mount_setattr
         * LSM 面, SELinux 侧近似 filesystem:remount
         * 登记不冒充真钩子名; relabel/idmap 面同此点。
         * 校验全过评估, 只放行结果不变。 */
        { static const char *rp[] = { "remount" };
          uk_secore_obj_hook(k, "", "filesystem", rp, 1,
                             "mount_setattr"); }
        uk_cap_hook(k, "sys_admin", "mount_setattr"); /* intercept phase17 */
        return 0; }
    case 440: { /* process_madvise(pidfd, iov, vlen, advice, flags)
        intercept-coverage phase11: 真内核
        ptrace_may_access; 目标已亡时既有结果不变,
        仅存活目标记决策。
        SELinux 可执行机制 phase49: 本体真施加 (旧面只
        回 iov 长度和, 坏 advice/flags/未映射全假成功,
        DONTNEED 不清零)。宿主实测钉版: advice 允集
        {0,1,2,3,4,8,10..24}, 5/6/7/9/25+ EINVAL,
        flags 非零 EINVAL, vlen>1024 EINVAL, iov 坏
        指针 EFAULT, 未映射 ENOMEM, 多 iov 部分成功
        回已处理字节。清零类 (DONTNEED4/FREE8/
        DONTNEED_LOCKED24, FREE 同 guest madvise
        phase48 口径) 施加前等待区先自目标 mm 快照
        pin 脱钩, EXT_ARG 读 pin 不读清零后同址毒
        pad; 非清零 advice 只校验计数不改内容不误
        脱钩 (COLD/PAGEOUT 等无内容面, DONTFORK/
        WIPEONFORK VMA 标志面未建模登记)。地址对齐
        沿 guest 既有宽松口径 (intercept phase11
        未对齐小 iov), 不冒充宿主对齐执法。只放行
        不变。 */
        uint32_t i; uint64_t total = 0;
        uint64_t (*snap)[2] = NULL;
        uk_proc *q; uint8_t *tmem; uk_mmap_region *tmaps;
        uint8_t *tpg; int32_t err49 = 0;
        if (a0 >= UK_NFD || !k->fds[a0].used ||
            k->fds[a0].kind != UK_FD_PIDFD) return -UK_EBADF;
        q = uk_proc_find(k, s->pidfds[k->fds[a0].obj].pid);
        if (q) uk_secore_proc_hook(k, q, "ptrace",
                                   "process_madvise");
        if (!q) { /* 目标已亡: 既有结果不变 (phase11) */
            uint64_t dsnap[16][2];
            if (a2 > 16) return -UK_EINVAL;
            if (uk_mem_check(k, a1, a2 * 16u, 1))
                return -UK_EFAULT;
            memcpy(dsnap, k->mem + a1, a2 * 16u);
            for (i = 0; i < a2; i++) total += dsnap[i][1];
            return (int32_t)total;
        }
        if (a4) return -UK_EINVAL;
        if (a3 > 24 || a3 == 5 || a3 == 6 || a3 == 7 ||
            a3 == 9) return -UK_EINVAL;
        if (a2 > 1024) return -UK_EINVAL;
        if (a2 && uk_mem_check(k, a1, a2 * 16u, 1))
            return -UK_EFAULT;
        if (a2) {
            snap = (uint64_t (*)[2])xmalloc(a2 * 16u);
            memcpy(snap, k->mem + a1, a2 * 16u);
        }
        if (k->mm_owner == q->pid) {
            tmem = k->mem; tmaps = k->maps; tpg = k->pg_state;
        } else {
            tmem = q->mm_mem; tmaps = q->mm_maps;
            tpg = q->mm_pg;
        }
        if (!tmem) { free(snap); return -UK_EFAULT; }
        for (i = 0; i < a2; i++) {
            uint64_t base = snap[i][0], len = snap[i][1];
            uint32_t pg;
            if (!len) continue;
            if (base >= UK_MEM || len > UK_MEM - base) {
                err49 = UK_EFAULT; break;
            }
            for (pg = (uint32_t)(base / UK_PG);
                 pg <= (uint32_t)((base + len - 1) / UK_PG);
                 pg++) {
                int mi, covered = 0;
                if (!tpg || tpg[pg] != 2) continue;
                if (tmaps)
                    for (mi = 0; mi < UK_NMAP; mi++)
                        if (tmaps[mi].used &&
                            pg * UK_PG >= tmaps[mi].addr &&
                            pg * UK_PG - tmaps[mi].addr <
                                tmaps[mi].len) {
                            covered = 1; break;
                        }
                if (!covered) { err49 = UK_ENOMEM; break; }
            }
            if (err49) break;
            if (a3 == 4 && tmaps) {
                /* phase66: 普通 DONTNEED 撞目标锁定区
                 * EINVAL 不清内容, 同 guest madvise;
                 * 本 iov 不计数, 前 iov 已施加回部分
                 * 字节同 phase49。 */
                int mi66, bad66 = 0;
                for (mi66 = 0; mi66 < UK_NMAP; mi66++) {
                    uk_mmap_region *r66 = &tmaps[mi66];
                    if (r66->used && r66->locked56 &&
                        r66->addr < base + len &&
                        base < (uint64_t)r66->addr + r66->len)
                        bad66 = 1;
                }
                if (bad66) { err49 = UK_EINVAL; break; }
            }
            if (a3 == 8 && tmaps) {
                /* phase67: FREE 撞目标锁定/共享/文件区
                 * EINVAL 不清内容, 同 guest madvise;
                 * 本 iov 不计数。 */
                int mi67, bad67 = 0;
                for (mi67 = 0; mi67 < UK_NMAP; mi67++) {
                    uk_mmap_region *r67 = &tmaps[mi67];
                    if (r67->used && r67->addr < base + len &&
                        base < (uint64_t)r67->addr + r67->len &&
                        (r67->locked56 || r67->shared ||
                         r67->file != -1 || r67->devfile))
                        bad67 = 1;
                }
                if (bad67) { err49 = UK_EINVAL; break; }
            }
            if (a3 == 8) {
                /* phase67: FREE 内容保留标惰性驻留,
                 * pin 先快照脱钩同 guest。 */
                uk_wait_region_cover_mem(k, tmem,
                                         (uint32_t)base,
                                         (uint32_t)len, 0, 0);
                if (tmaps == k->maps)
                    (void)uk_madvise_fork_flags(
                        k, (uint32_t)base,
                        uk_align_up((uint32_t)len, UK_PG), 8);
                else if (tmaps) {
                    int mi;
                    for (mi = 0; mi < UK_NMAP; mi++) {
                        uk_mmap_region *r = &tmaps[mi];
                        if (r->used && r->addr >= base &&
                            r->addr < base + len &&
                            r->residency != 1 &&
                            r->residency != 3 &&
                            r->residency != 4) {
                            r->residency = 6;
                            uk_pg_touch_reset68(tpg, r, 6);
                        }
                    }
                }
            } else if (a3 == 4 || a3 == 24) {
                uk_wait_region_cover_mem(k, tmem,
                                         (uint32_t)base,
                                         (uint32_t)len, 0, 0);
                uk_guest_mem_clear(tmem + base,
                                   (uint32_t)len);
                /* SELinux 可执行机制 phase52: DONTNEED/
                 * DONTNEED_LOCKED 记非驻留 (mincore 0);
                 * 当前 mm 走 split 助手, 跨进程保存态
                 * 只标整区对齐覆盖段登记同下。 */
                if (a3 == 4 || a3 == 24) {
                    if (tmaps == k->maps)
                        (void)uk_madvise_fork_flags(
                            k, (uint32_t)base,
                            uk_align_up((uint32_t)len, UK_PG), 4);
                    else if (tmaps) {
                        int mi;
                        for (mi = 0; mi < UK_NMAP; mi++) {
                            uk_mmap_region *r = &tmaps[mi];
                            if (r->used && r->addr >= base &&
                                r->addr < base + len) {
                                r->residency = 2;
                                uk_pg_touch_reset68(
                                    tpg, r, 0);
                            }
                        }
                    }
                }
            } else if (a3 >= 10 && a3 <= 23) {
                /* SELinux 可执行机制 phase52: COLD/PAGEOUT/
                 * POPULATE 驻留面同 guest madvise (POPULATE
                 * 权限整段先校验)。phase51: MERGEABLE/
                 * DONTDUMP/HUGEPAGE 标志同 guest madvise。
                 * phase50: fork 标志
                 * 面同 guest madvise (宿主实测 wipe 共享
                 * EINVAL)。当前 mm 走 split 助手; 跨进程
                 * 保存态只标整区对齐覆盖段, 部分段不
                 * split 登记。校验失败本 iov 不计数,
                 * 前 iov 已施加回部分字节同 phase49。 */
                if (tmaps == k->maps) {
                    int e50 = uk_madvise_fork_flags(
                        k, (uint32_t)base,
                        uk_align_up((uint32_t)len, UK_PG),
                        a3);
                    if (e50) { err49 = -e50; break; }
                } else if (tmaps) {
                    int mi, bad50 = 0;
                    if (a3 == 18)
                        for (mi = 0; mi < UK_NMAP; mi++) {
                            uk_mmap_region *r = &tmaps[mi];
                            if (r->used && r->addr >= base &&
                                r->addr < base + len &&
                                (r->file != -1 || r->shared ||
                                 r->devfile)) bad50 = 1;
                        }
                    if (a3 == 22 || a3 == 23)
                        for (mi = 0; mi < UK_NMAP; mi++) {
                            uk_mmap_region *r = &tmaps[mi];
                            if (r->used && r->addr >= base &&
                                r->addr < base + len &&
                                !(r->prot &
                                  (a3 == 22 ? 1u : 2u)))
                                bad50 = 1;
                        }
                    if (bad50) { err49 = UK_EINVAL; break; }
                    for (mi = 0; mi < UK_NMAP; mi++) {
                        uk_mmap_region *r = &tmaps[mi];
                        if (!r->used || r->addr >= base + len ||
                            base >= r->addr + r->len) continue;
                        if (a3 == 10) r->dontfork = 1;
                        else if (a3 == 11) r->dontfork = 0;
                        else if (a3 == 12) r->mergeable = 1;
                        else if (a3 == 13) r->mergeable = 0;
                        else if (a3 == 14) r->hugepage = 1;
                        else if (a3 == 15) r->hugepage = 2;
                        else if (a3 == 16) r->dontdump = 1;
                        else if (a3 == 17) r->dontdump = 0;
                        else if (a3 == 18) r->wipeonfork = 1;
                        else if (a3 == 19) r->wipeonfork = 0;
                        else if (a3 >= 20 && a3 <= 23) {
                            r->residency = a3 == 20 ? 3 :
                                           a3 == 21 ? 4 : 1;
                            uk_pg_touch_reset68(tpg, r, 1);
                        }
                    }
                }
            }
            total += len;
        }
        free(snap);
        if (err49 && !total) return -err49;
        return (int32_t)total; }
    case 444: { /* landlock_create_ruleset(attr,size,flags):
                   * 规则集真建/校验; restrict 无强制面不假装 (446) */
        uint8_t v[24]; uint64_t hfs = 0, hnet = 0, scoped = 0; int i;
        if (a2 == 1) { /* LANDLOCK_CREATE_RULESET_VERSION */
            if (a0 || a1) return -UK_EINVAL;
            /* dual-diff phase5: 版号与强制面同源。fs 全位
             * (含 TRUNCATE v3/IOCTL_DEV v5, ioctl 面 phase5
             * 补强制) + net v4 + scoped v6 均已强制, 旧版
             * 4 低报致程序不用 scoped/ioctl 面; 宿主 v8
             * 的 v7+ 面未建模不冒充, 报 6。 */
            return 6;
        }
        if (a2) return -UK_EINVAL;
        if (a1 < 8 || a1 > 24) return -UK_EINVAL;
        memset(v, 0, sizeof(v));
        if (ukx_gread(k, a0, v, a1)) return -UK_EFAULT;
        memcpy(&hfs, v, 8);
        if (a1 >= 16) memcpy(&hnet, v + 8, 8);
        if (a1 >= 24) memcpy(&scoped, v + 16, 8);
        if (!hfs && !hnet && !scoped) return -UK_EINVAL;
        /* dual-diff phase5: fs 已知位至 IOCTL_DEV bit15;
         * 旧掩码 0x1ffff 多放未知 bit16 (宿主 v8 实测
         * EINVAL), 静默接受未强制面与 phase26 口径冲突。 */
        if (hfs & ~0xffffull) return -UK_EINVAL;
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
        if (!uk_nnp_get(k, p, uk_tls_tid) &&
                !uk_has_cap(p, 21)) /* CVE phase31 本线程 NNP 门 */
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
        gpath[0] = 0;
        if (a3 & ~0x1100u) return -UK_EINVAL;
        { int e_ = vm_str(k, a1, raw, sizeof(raw)); if (e_) return e_; }
        if ((a3 & 0x1000u) && !raw[0]) {
            if (a0 >= UK_NFD || !k->fds[a0].used) return -UK_EBADF;
            /* intercept phase98: EMPTY_PATH 其余 fd 形同
             * fchmod 面 (phase97 登记尾项, 旧面恒 EINVAL
             * 分叉): anon_inode ENOTSUP、ns EPERM、stdio
             * 存通道表、socket/匿名 pipe 存对象 mode 同
             * stat 单源; FIFO 节点 pipe 落文件条目面
             * (下方 fi), 不在此列。只放行。 */
            if (uk_anon_inode_kind(k->fds[a0].kind))
                return -UK_ENOTSUP;
            if (k->fds[a0].kind == UK_FD_NS) return -UK_EPERM;
            if (k->fds[a0].kind == UK_FD_STDIO) {
                static const char *sap98[] = {"setattr"};
                uint32_t nm = a2 & 07777u, owner, og98;
                uk_proc *pr = uk_cur_proc(k);
                if (k->fds[a0].obj < 0 || k->fds[a0].obj > 2)
                    return -UK_EBADF;
                uk_stdio_owner(k, &k->fds[a0], &owner, &og98);
                if (!uk_has_cap(pr, 3) &&
                    uk_p_fsuid(pr) != owner)
                    return -UK_EPERM;
                if (uk_p_fsuid(pr) != owner)
                    uk_cap_hook(k, "fowner", "fchmodat2");
                if (!uk_has_cap(pr, 4) &&
                    !uk_in_group(pr, pr->egid))
                    nm &= ~02000u;
                e = uk_hook_named(k, k->fds[a0].ctx,
                                  uk_fd_setattr_cls(k, &k->fds[a0]),
                                  sap98, 1, "fchmodat2");
                if (e) return e;
                k->stdio_inode[k->fds[a0].obj].mode = nm;
                k->stdio_inode[k->fds[a0].obj].mode_set = 1;
                return 0;
            }
            if (k->fds[a0].kind == UK_FD_SOCK ||
                (k->fds[a0].kind == UK_FD_PIPE &&
                 !(k->fds[a0].file < UK_NFILE &&
                   k->files[k->fds[a0].file].used &&
                   (k->files[k->fds[a0].file].mode &
                    0170000u) == 0010000u &&
                   k->files[k->fds[a0].file].fifo_pipe ==
                       (uint32_t)(k->fds[a0].obj + 1)))) {
                static const char *sap98s[] = {"setattr"};
                uint32_t nm = a2 & 07777u, owner, og98;
                uk_proc *pr = uk_cur_proc(k);
                if (k->fds[a0].kind == UK_FD_SOCK) {
                    if (k->fds[a0].obj < 0 ||
                        k->fds[a0].obj >= UK_NSOCK ||
                        !k->socks[k->fds[a0].obj].used)
                        return -UK_EBADF;
                } else if (k->fds[a0].obj < 0 ||
                           k->fds[a0].obj >= UK_NPIPE ||
                           !k->pipes[k->fds[a0].obj].used)
                    return -UK_EBADF;
                (void)uk_stream_fd_owner(k, &k->fds[a0],
                                         &owner, &og98);
                if (!uk_has_cap(pr, 3) &&
                    uk_p_fsuid(pr) != owner)
                    return -UK_EPERM;
                if (!uk_has_cap(pr, 4) &&
                    !uk_in_group(pr, pr->egid))
                    nm &= ~02000u;
                e = uk_hook_named(k, k->fds[a0].ctx,
                                  uk_fd_setattr_cls(k, &k->fds[a0]),
                                  sap98s, 1, "fchmodat2");
                if (e) return e;
                if (k->fds[a0].kind == UK_FD_SOCK)
                    k->socks[k->fds[a0].obj].mode = nm;
                else
                    k->pipes[k->fds[a0].obj].mode = nm;
                return 0;
            }
            /* intercept phase97: EMPTY_PATH 字符设备/pts
             * slave fd 同 fchmod 面 (旧面 EINVAL 分叉):
             * DAC 属主、chr_file:setattr、mode 落
             * dev_inode/slave 表同 stat 单源。 */
            if (uk_chardev_idx(&k->fds[a0]) >= 0 ||
                k->fds[a0].kind == UK_FD_PTY_SLAVE) {
                static const char *sap97[] = {"setattr"};
                uint32_t nm = a2 & 07777u, owner = k->uid, og97;
                uk_proc *pr = uk_cur_proc(k);
                int idx = uk_chardev_idx(&k->fds[a0]);
                (void)uk_chardev_owner(k, &k->fds[a0],
                                       &owner, &og97);
                if (!uk_has_cap(pr, 3) &&
                    uk_p_fsuid(pr) != owner)
                    return -UK_EPERM;
                if (uk_p_fsuid(pr) != owner)
                    uk_cap_hook(k, "fowner", "fchmodat2");
                if (!uk_has_cap(pr, 4) &&
                    !uk_in_group(pr, pr->egid))
                    nm &= ~02000u;
                e = uk_hook_named(k, k->fds[a0].ctx,
                                  uk_fd_setattr_cls(k, &k->fds[a0]),
                                  sap97, 1, "fchmodat2");
                if (e) return e;
                if (idx >= 0) {
                    k->dev_inode[idx].mode = nm;
                    k->dev_inode[idx].mode_set = 1;
                    if (idx >= 6 && idx < 22 &&
                        k->fds[a0].file < UK_NFILE &&
                        k->files[k->fds[a0].file].used &&
                        !k->files[k->fds[a0].file].is_ashmem)
                        k->files[k->fds[a0].file].mode = nm;
                } else if (k->fds[a0].obj >= 0 &&
                           k->fds[a0].obj < UK_NTTY) {
                    k->ttys[k->fds[a0].obj].slave_mode = nm;
                    k->ttys[k->fds[a0].obj].slave_mode_set = 1;
                } else return -UK_EBADF;
                return 0;
            }
            if (k->fds[a0].kind == UK_FD_HOSTFILE ||
                k->fds[a0].kind == UK_FD_DIR) {
                /* intercept phase98: EMPTY_PATH 已删目录/
                 * 文件 fd 存 snap_mode 同 fchmod (旧面
                 * copyup 失败 EROFS 分叉)。 */
                if (k->fds[a0].obj >= 0 &&
                    k->fds[a0].obj < UK_NHOSTF &&
                    uk_hostfile_deleted(
                        k, &k->hostfiles[k->fds[a0].obj])) {
                    static const char *sap98d[] = {"setattr"};
                    uk_hostfile *hf98 =
                        &k->hostfiles[k->fds[a0].obj];
                    uint32_t nm = a2 & 07777u;
                    uk_proc *pr = uk_cur_proc(k);
                    if (!uk_has_cap(pr, 4) &&
                        !uk_in_group(pr, pr->egid))
                        nm &= ~02000u;
                    e = uk_hook_named(
                        k, k->fds[a0].ctx,
                        uk_fd_setattr_cls(k, &k->fds[a0]),
                        sap98d, 1, "fchmodat2");
                    if (e) return e;
                    hf98->snap_mode =
                        (hf98->snap_mode & 0170000u
                         ? hf98->snap_mode & 0170000u
                         : (k->fds[a0].kind == UK_FD_DIR
                            ? 0040000u : 0100000u)) | nm;
                    if (hf98->dir_fi >= 0 &&
                        hf98->dir_fi < UK_NFILE &&
                        k->files[hf98->dir_fi].used &&
                        k->files[hf98->dir_fi].gen ==
                            hf98->dir_gen)
                        k->files[hf98->dir_fi].mode =
                            (k->files[hf98->dir_fi].mode &
                             0170000u) | nm;
                    return 0;
                }
                /* intercept phase97: EMPTY_PATH 合成目录
                 * fd 落 synth_dir 表同 fchmod phase80
                 * (旧面 copyup 失败 EROFS 分叉)。 */
                { char res97[UK_PATH_CAP];
                  if (uk_synth_dir_fd_resolved(
                          k, &k->fds[a0], res97, sizeof(res97)))
                      return uk_synth_dir_fd_chmod(
                          k, &k->fds[a0], res97, (uint32_t)a2,
                          "fchmodat2"); }
                uk_memfs_path(k, k->hostfiles[k->fds[a0].obj].guest,
                              mpath, sizeof(mpath));
                fi = uk_file_find(k, mpath);
                if (fi < 0) fi = uk_overlay_copyup(
                    k, k->hostfiles[k->fds[a0].obj].guest, mpath);
                if (fi < 0) return -UK_EROFS;
            } else if (k->fds[a0].kind == UK_FD_FILE ||
                       k->fds[a0].kind == UK_FD_PIPE)
                /* intercept phase98: FIFO 节点 pipe fd 落
                 * 文件条目面同 fchmod (fstat/path 同步)。 */
                fi = (int32_t)k->fds[a0].file;
            else return -UK_EINVAL;
            if (fi < 0 || fi >= UK_NFILE ||
                !k->files[fi].used) return -UK_EBADF;
        } else {
            /* intercept phase96: 空路径无 EMPTY_PATH 宿主
             * ENOENT; 尾形须目录同 fchmodat phase92 单源
             * (文件/链接到文件/ ENOTDIR, 链接到目录/ 照常
             * 且清 NOFOLLOW); NOFOLLOW 遇链接 ENOTSUP
             * 是 fchmodat2 口径, 旧 fchmodat 全忽略 flags。 */
            if (!raw[0]) return -UK_ENOENT;
            e = uk_resolve_path(k, a0, raw, gpath, sizeof(gpath));
            if (e) return e;
            { int e96 = uk_trail_dir_check92(k, a0, raw, gpath,
                                             0, NULL, 0);
              if (e96 < 0) return e96;
              if (e96 == 1) a3 &= ~0x100u; }
            { char resolved[UK_PATH_CAP];
              /* intercept phase48: 最终链接跟随; NOFOLLOW
               * 遇链接 ENOTSUP (宿主实测) */
              fi = uk_setattr_resolve(k, gpath,
                                      (a3 & 0x100u) ? 2 : 0,
                                      resolved, sizeof(resolved));
              if (fi < 0 && fi != -UK_ENOENT) return fi;
              if (fi < 0) {
                if (uk_is_dir_guest(k, resolved)) {
                    /* intercept phase97: 合成目录同
                     * fchmodat phase74/76/79: 只读挂载
                     * resolved 先判、dir:setattr 决策、
                     * mode 落 synth_dir 表同 stat 单源
                     * (旧面成功不落存储恒 0755 分叉);
                     * 祖先搜索 x 双面保留。 */
                    static const char *sap97d[] = {"setattr"};
                    int re97 = uk_mount_ro_check(k, resolved);
                    int si97;
                    if (re97) return re97;
                    e = uk_hook_named(
                        k, uk_label_for_path(k->pol, resolved),
                        "dir", sap97d, 1, "fchmodat2");
                    if (e) return e;
                    si97 = uk_synth_dir_inode_get(k, resolved);
                    if (si97 >= 0) {
                        uint32_t nm97 = a2 & 07777u;
                        uint32_t og97 =
                            k->synth_dir_inode[si97].owner_set
                            ? k->synth_dir_inode[si97].gid : 0;
                        if (!uk_has_cap(uk_cur_proc(k), 4) &&
                            !uk_in_group(uk_cur_proc(k), og97))
                            nm97 &= ~02000u;
                        k->synth_dir_inode[si97].mode = nm97;
                        k->synth_dir_inode[si97].mode_set = 1;
                    }
                    uk_ancestor_search_hook_link(k, gpath, NULL,
                                                 "fchmodat2", 0);
                    return 0; } /* BT2 合成目录 */
                /* intercept phase96: fchmodat2 字符设备面
                 * (直路径/经链接 resolved, 旧面 ENOENT 与
                 * fchmodat 分叉; NOFOLLOW 遇链接已 ENOTSUP
                 * 早返, 本体设备照常)。同 fchmodat 口径:
                 * 只读挂载先判、DAC 属主、chr_file:setattr
                 * 决策、mode 落 dev_inode 同 stat 单源。 */
                { int cidx = uk_synth_covered(k, resolved) ? -1
                             : uk_chardev_path_idx(resolved);
                  int sidx97 = -1;
                  if (cidx >= 6 && cidx < 22) { uint8_t dv96;
                      if (uk_dev_classify(k, resolved, &dv96) < 0)
                          return -UK_ENOENT; }
                  /* intercept phase97: pts slave 直路径/
                   * 经链接 resolved 面同 fchmodat (旧面
                   * ENOENT 分叉; NOFOLLOW 遇链接已
                   * ENOTSUP 早返, 本体照常)。 */
                  if (cidx < 0 && !uk_synth_covered(k, resolved) &&
                      !strncmp(resolved, "/dev/pts/", 9) &&
                      resolved[9])
                      sidx97 = uk_pts_lookup(k,
                                             atoi(resolved + 9));
                  if (cidx >= 0 || sidx97 >= 0) {
                      static const char *sap96[] = {"setattr"};
                      uint32_t nm = a2 & 07777u, owner = k->uid;
                      uk_proc *pr = uk_cur_proc(k);
                      int re96 = uk_mount_ro_check(k, resolved);
                      if (re96) return re96;
                      if (cidx >= 0 &&
                          k->dev_inode[cidx].owner_set)
                          owner = k->dev_inode[cidx].uid;
                      else if (sidx97 >= 0 &&
                               k->ttys[sidx97].slave_owner_set)
                          owner = k->ttys[sidx97].slave_uid;
                      if (!uk_has_cap(pr, 3) &&
                          uk_p_fsuid(pr) != owner)
                          return -UK_EPERM;
                      if (uk_p_fsuid(pr) != owner)
                          uk_cap_hook(k, "fowner", "fchmodat2");
                      if (!uk_has_cap(pr, 4) &&
                          !uk_in_group(pr, pr->egid))
                          nm &= ~02000u;
                      e = uk_hook_named(
                          k, uk_label_for_path(k->pol, resolved),
                          "chr_file", sap96, 1, "fchmodat2");
                      if (e) return e;
                      if (cidx >= 0) {
                      k->dev_inode[cidx].mode = nm;
                      k->dev_inode[cidx].mode_set = 1;
                      } else {
                          k->ttys[sidx97].slave_mode = nm;
                          k->ttys[sidx97].slave_mode_set = 1;
                      }
                      if (cidx >= 6 && cidx < 22) {
                          int32_t pfi = uk_file_find(k, resolved);
                          if (pfi >= 0 &&
                              !k->files[pfi].is_ashmem)
                              k->files[pfi].mode = nm;
                      }
                      uk_ancestor_search_hook_link(
                          k, gpath, NULL, "fchmodat2", 0);
                      return 0;
                  } }
                return -UK_ENOENT;
              }
              { int re_ = uk_mount_ro_check(k, resolved);
                if (re_) return re_; } }
        }
        { uint32_t nm; /* guest phase5: DAC 属主/CAP_FOWNER 同 fchmodat */
          static const char *sap46[] = {"setattr"};
          e = uk_chmod_check(k, fi, a2, &nm); if (e) return e;
          /* intercept phase46: fchmodat2 此前只有祖先搜索面,
           * 非属主 capability:fowner 与 file:setattr 零决策,
           * 与 fchmod/fchmodat 对齐 (路径/EMPTY_PATH 两形同点,
           * 合成目录早返无文件项不决策, 校验失败不决策)。 */
          if (uk_p_fsuid(uk_cur_proc(k)) != k->files[fi].uid)
              uk_cap_hook(k, "fowner", "fchmodat2");
          e = uk_hook_named(k, k->files[fi].ctx, "file", sap46, 1,
                            "fchmodat2");
          if (e) return e;
          k->files[fi].mode = (k->files[fi].mode & 0170000u) | nm; }
        /* intercept phase45/48: fchmodat2 路径面祖先搜索 x
         * (AT_EMPTY_PATH fd 面 gpath 空不记; 最终链接双面) */
        if (gpath[0]) uk_ancestor_search_hook_link(k, gpath, NULL,
                                                   "fchmodat2", 0);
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
        /* NO_MMAP/ATTACH_WQ 未建模;
         * syscall_fail phase88: SQPOLL(2) 真面落地 —
         * enter 边界消费全部 SQE (含非固定文件);
         * SQ_AFF(4) 须 SQPOLL 且 sq_thread_cpu <
         * possible cpus, 否则 -EINVAL (真口径)。
         * intercept phase104: IOPOLL(1) 放行 — 本模型
         * 完成同步内联投递即 poll 面, 且 REGISTER_NAPI
         * (27) 须 IOPOLL 环 (man), 旧面 setup 恒拒使
         * NAPI 成功面不可达。真设备 poll 未建模登记。
         * syscall_fail phase70: SQE128(1024)/CQE32(2048)
         * 真面落地 (步长面见 enter/mmap), 可独立/组合。
         * syscall_fail phase71: NO_SQARRAY(65536, 宿主
         * io_uring.h 1<<16) 真面落地, enter 按环序直取
         * SQE 不读 sq array (见 enter)。只放行不变。 */
        if (flags & (32u | 16384u))
            return -UK_EINVAL;
        if ((flags & 4u) && !(flags & 2u)) return -UK_EINVAL;
        if ((flags & 6u) == 6u) { /* phase88 SQ_AFF cpu 界 */
            uint32_t cpu88; memcpy(&cpu88, v + 12, 4);
            if (cpu88 >= uk_guest_possible_cpus())
                return -UK_EINVAL;
        }
        if (flags & ~0x1fe7fu) return -UK_EINVAL;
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
        /* phase60: R_DISABLED(8192) 态登记, ENABLE_RINGS
         * 迁移; WAIT_ARG 区仅 disabled 期可注册 */
        s->uring[i].setup_flags = flags;
        s->uring[i].enabled = !(flags & 8192u);
        if (flags & 2u) { /* phase88 */
            memcpy(&s->uring[i].sq_thread_cpu, v + 12, 4);
            memcpy(&s->uring[i].sq_thread_idle, v + 16, 4);
        }
        memset(v, 0, sizeof(v));
        uk_put32(v, 0, sqe_n); uk_put32(v, 4, cqe_n);
        uk_put32(v, 8, flags);
        uk_put32(v, 12, s->uring[i].sq_thread_cpu); /* phase88 */
        uk_put32(v, 16, s->uring[i].sq_thread_idle);
        /* syscall_fail phase66: features 按真 UAPI 位宣称
         * 已落地真面 — RW_CUR_POS(1<<3) | POLL_32BITS(1<<6)
         * | EXT_ARG(1<<8, phase54) | CQE_SKIP(1<<11) |
         * REG_REG_RING(1<<13, phase56/57) |
         * MIN_TIMEOUT(1<<15, phase64/65 批窗口)。
         * syscall_fail phase68: 纠 phase67 位错 —
         * CUR_PERSONALITY 真值 (1<<4) 非 (1<<1)
         * (宿主 io_uring.h 核对), (1<<1) 实为
         * NODROP, 本轮 CQ 溢出暂存真面落地后同宣称。
         * syscall_fail phase69: SINGLE_MMAP(1<<0) 真面
         * 落地同宣称, features = 43355。
         * syscall_fail phase72: LINKED_FILE(1<<12) —
         * IO_LINK/HARDLINK 链 sever/取消 + OPENAT
         * direct descriptor 后置文件赋值同批真面落地
         * 同宣称, features = 47451。
         * syscall_fail phase73: RSRC_TAGS(1<<10) —
         * REGISTER_FILES2/BUFFERS2/FILES_UPDATE2/
         * BUFFERS_UPDATE 带 tag 注册/更新 + SPARSE
         * 稀疏表 + READ_FIXED/WRITE_FIXED 真面落地
         * 同宣称, features = 48475。
         * syscall_fail phase74: NATIVE_WORKERS(1<<9)
         * — REGISTER_IOWQ_AFF/UNREGISTER_IOWQ_AFF/
         * REGISTER_IOWQ_MAX_WORKERS worker 面真面
         * 落地同宣称, features = 48987。
         * syscall_fail phase75: SUBMIT_STABLE(1<<2) —
         * 批 SQE 快照 + 同步消费真面落地同宣称,
         * features = 48991。
         * syscall_fail phase87: FAST_POLL(1<<5) —
         * POLL_ADD 武装等待/multishot/POLL_REMOVE/
         * UPDATE 真面落地同宣称, features = 49023。
         * syscall_fail phase88: SQPOLL_NONFIXED(1<<7)
         * — SQPOLL setup/SQ_AFF 校验 + enter 边界消费
         * 全部 SQE 含非固定文件真面落地同宣称,
         * features = 49151。只放行。 */
        uk_put32(v, 20, (1u << 0) | (1u << 1) | (1u << 2) |
                        (1u << 3) | (1u << 5) | (1u << 7) |
                        (1u << 4) | (1u << 6) | (1u << 8) |
                        (1u << 9) | (1u << 10) | (1u << 11) |
                        (1u << 12) | (1u << 13) | (1u << 15));
        /* syscall_fail phase69: sq_off@40/cq_off@80 全字段
         * 回填。sq 区 head0 tail4 mask8 entries12 flags16
         * dropped20 array24; cq 区紧随 sq array 之后,
         * cq_base=align8(24+sq_entries*4), cq_off 各字段
         * 为 cq_base+{0,4,8,12,16,20,24} (head/tail/mask/
         * entries/overflow/cqes/flags), guest 单次 mmap
         * offset0 覆盖 cq 区即双环可用 (SINGLE_MMAP);
         * 分开 mmap cq offset 旧面保留, cq 字段相对
         * cq_ring 基址口径不变。只放行不变。 */
        { uint32_t cb69 = (24u + sqe_n * 4u + 7u) & ~7u; int j69;
          for (j69 = 0; j69 < 7; j69++) {
              uk_put32(v, 40 + j69 * 4, (uint32_t)j69 * 4u);
              uk_put32(v, 80 + j69 * 4, cb69 + (uint32_t)j69 * 4u);
          } }
        if (ukx_gwrite(k, a1, v, 120)) return -UK_EFAULT;
        return ukx_alloc_fd_kind(k, UK_FD_IOURING, i, 0); }
    case 426: /* io_uring_enter(fd,to_submit,min_complete,flags,sig) */
        return ukx_uring_enter(k, a0, a1, a2, a3, a4, a5);
    case 427: { /* io_uring_register(fd, opcode, arg, nr_args) */
        int idx; uint32_t opcode = a1;
        ukx_uring_hook(k, "io_uring_register"); /* phase2 */
        ukx_uring_reg_hook(k, a1); /* intercept-coverage phase3 */
        /* syscall_fail phase57: USE_REGISTERED_RING(bit31)
         * 时 fd 为 phase56 注册 offset, 经 per-task 注册表
         * 解析环真执行 register 操作 (probe/files/buffers/
         * ring_fds/unregister 同面), 未登记 EBADF; 关真
         * fd 后注册 ref 持有仍可用。bit30 等其余高位不
         * 剥离, 落未知 opcode EINVAL。只放行不变。 */
        /* intercept phase105: REGISTER_SEND_MSG_RING(31)
         * 盲 opcode — fd 须 -1 (无源环), arg 为单个
         * MSG_RING SQE (64B), nr_args=1。SQE opcode
         * 须 MSG_RING(40), fd 为目标环。intercept
         * phase106 真 UAPI 纠正 (宿主 io_uring.h 核对,
         * phase105 布局误): addr=命令类型 (0
         * MSG_DATA/1 MSG_SEND_FD 未建 -ENOTSUP),
         * off=user_data, len=res, msg_ring_flags
         * CQE_SKIP(1) MSG_DATA 不适用 -EINVAL/
         * FLAGS_PASS(2) file_index@44 作 CQE flags,
         * ioprio/buf_index 非零 -EINVAL; 其余位/SQE
         * flags 非零 -EINVAL。目标环须已 mmap 双环
         * (同 SYNC_CANCEL 口径), CQE 经
         * ukx_cqe_post84 投递 (满入 NODROP 暂存),
         * eventfd 计数同步。fd=-1 非 31 opcode
         * -EBADF; 带源环 fd 调 31 落 switch -EINVAL。
         * per-task restrictions 本模型未建 (per-ring
         * 面不适用盲面), 登记。只放行不变。 */
        if (a0 == 0xffffffffu) {
            uint8_t q[64]; int32_t tfd; int tidx;
            uint64_t ud105; uint32_t mfl105, cfl105 = 0;
            uint32_t cq_head105, cq_tail105, cq_mask105;
            /* intercept phase109: QUERY(35) 无环面 */
            if (opcode == 35)
                return ukx_query109(k, a2, a3);
            if (opcode != 31) return -UK_EBADF;
            if (a3 != 1) return -UK_EINVAL;
            if (ukx_gread(k, a2, q, 64)) return -UK_EFAULT;
            if (q[0] != 40 || q[1]) return -UK_EINVAL;
            { uint16_t iop106, bi106; /* phase106 */
              memcpy(&iop106, q + 2, 2);
              memcpy(&bi106, q + 40, 2);
              if (iop106 || bi106) return -UK_EINVAL; }
            memcpy(&tfd, q + 4, 4);
            memcpy(&mfl105, q + 28, 4);
            if (mfl105 & ~3u) return -UK_EINVAL;
            { uint64_t cmd106; /* phase106 命令类型 */
              uint64_t a3_107; uint32_t fi107;
              memcpy(&cmd106, q + 16, 8);
              if (cmd106 > 1) return -UK_EINVAL;
              /* intercept phase107: 盲面无源环,
               * SEND_FD 维持 -ENOTSUP 登记; MSG_DATA
               * addr3 非零/无 FLAGS_PASS 时
               * file_index 非零 EINVAL 同 SQE 面。 */
              if (cmd106 == 1) return -UK_ENOTSUP;
              if (mfl105 & 1u) return -UK_EINVAL;
              memcpy(&a3_107, q + 48, 8);
              memcpy(&fi107, q + 44, 4);
              if (a3_107) return -UK_EINVAL;
              if (!(mfl105 & 2u) && fi107)
                  return -UK_EINVAL; }
            /* intercept phase108: 盲面同 msg_ring 核心,
             * 目标非环/disabled 回 -EBADFD 同 SQE 面。 */
            if (tfd < 0 || tfd >= (int32_t)UK_NFD ||
                !k->fds[tfd].used ||
                k->fds[tfd].kind != UK_FD_IOURING)
                return -77; /* -EBADFD phase108 */
            tidx = k->fds[tfd].obj;
            if (tidx < 0 || tidx >= UK_NURING ||
                !s->uring[tidx].used ||
                !s->uring[tidx].enabled)
                return -77; /* -EBADFD phase108 */
            if (!s->uring[tidx].cq_ring ||
                !s->uring[tidx].sq_ring)
                return -UK_EINVAL;
            memcpy(&ud105, q + 8, 8); /* phase106 off=ud */
            if (mfl105 & 2u) memcpy(&cfl105, q + 44, 4);
            cq_head105 = ukx_rd32(k, s->uring[tidx].cq_ring);
            cq_tail105 = ukx_rd32(k, s->uring[tidx].cq_ring + 4);
            cq_mask105 = ukx_rd32(k, s->uring[tidx].cq_ring + 8);
            if (ukx_cqe_post84(k, tidx, cq_head105,
                    &cq_tail105, cq_mask105, ud105,
                    (int32_t)ukx_rd32(k, a2 + 24), cfl105))
                return -UK_EFAULT;
            ukx_wr32(k, s->uring[tidx].cq_ring + 4, cq_tail105);
            if (s->uring[tidx].eventfd_obj >= 0 &&
                s->uring[tidx].eventfd_obj < UK_NEVENTFD &&
                k->eventfds[s->uring[tidx].eventfd_obj].used) {
                k->eventfds[s->uring[tidx].eventfd_obj]
                    .counter++;
                k->eventfds[s->uring[tidx].eventfd_obj].gen++;
            }
            return 0;
        }
        if (opcode & 0x80000000u) {
            opcode &= 0x7fffffffu;
            idx = ukx_ringfd_lookup(k, a0);
            if (idx < 0) return -UK_EBADF;
        } else {
            if (a0 >= UK_NFD || !k->fds[a0].used ||
                k->fds[a0].kind != UK_FD_IOURING) return -UK_EBADF;
            idx = k->fds[a0].obj;
        }
        if (idx < 0 || idx >= UK_NURING || !s->uring[idx].used)
            return -UK_EBADF;
        /* syscall_fail phase62: restrictions register 执法
         * 仅启用后 (disabled 期注册不受限, ENABLE_RINGS
         * 本身在 disabled 期完成); 未 allowlist 回
         * -EACCES(13), 先于各 opcode 自身校验。 */
        if (s->uring[idx].restr_registered &&
            s->uring[idx].enabled &&
            (opcode >= 64 ||
             !(s->uring[idx].restr_reg_ops & (1ull << opcode))))
            return -13; /* -EACCES */
        switch (opcode) {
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
            memset(s->uring[idx].buf_tags, 0,
                   sizeof(s->uring[idx].buf_tags)); /* phase73 */
            return 0; }
        case 1: s->uring[idx].nbuffers = 0;
            memset(s->uring[idx].buf_tags, 0,
                   sizeof(s->uring[idx].buf_tags)); /* phase73 */
            return 0;
        case 2: { /* REGISTER_FILES */
            uint32_t i; int32_t nf89[64];
            if (!a3 || a3 > 64) return -UK_EINVAL;
            /* CVE phase89: 整批先校验后提交 (旧面后段
             * 坏 fd 时前段已半登记), 槽盖 fd gen。 */
            for (i = 0; i < a3; i++) {
                int32_t f = (int32_t)ukx_rd32(k, a2 + i * 4);
                if (f < -1) return -UK_EINVAL;
                if (f >= 0 && (f >= (int32_t)UK_NFD ||
                               !k->fds[f].used))
                    return -UK_EBADF;
                nf89[i] = f;
            }
            /* CVE phase99: 整表替换先扩 nfiles 供持有
             * 扫描认新槽, 逐槽装副本释旧, 表外旧槽清。 */
            { int oldn99 = s->uring[idx].nfiles;
              if ((int)a3 > oldn99)
                  s->uring[idx].nfiles = (int)a3;
              for (i = 0; i < a3; i++)
                  ukx_reg_slot_set99(k, idx, (int)i, nf89[i],
                      nf89[i] >= 0
                      ? ukx_fd_stamp_gen_cve86(k, nf89[i])
                      : 0, NULL);
              for (i = a3; i < (uint32_t)oldn99 && i < 64; i++)
                  ukx_reg_slot_clear99(k, idx, (int)i);
              s->uring[idx].nfiles = (int)a3; }
            memset(s->uring[idx].file_tags, 0,
                   sizeof(s->uring[idx].file_tags)); /* phase73 */
            return 0; }
        case 3: ukx_reg_clear_all99(k, idx); /* CVE99 */
            memset(s->uring[idx].file_gens, 0,
                   sizeof(s->uring[idx].file_gens)); /* CVE89 */
            memset(s->uring[idx].file_tags, 0,
                   sizeof(s->uring[idx].file_tags)); /* phase73 */
            return 0;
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
            uint32_t off, i; int32_t nf89[64];
            off = ukx_rd32(k, a2);
            /* CVE phase89: 旧面零校验直写裸号 (坏 fd/-2
             * 静默入槽, off+a3 回绕可越界写), 同 UPDATE2
             * 口径整批先校验后提交, 槽盖 fd gen。 */
            if (off > 64 || a3 > 64 - off) return -UK_EINVAL;
            for (i = 0; i < a3; i++) {
                int32_t f = (int32_t)ukx_rd32(
                    k, a2 + 8 + i * 4);
                if (f < -1) return -UK_EINVAL;
                if (f >= 0 && (f >= (int32_t)UK_NFD ||
                               !k->fds[f].used))
                    return -UK_EBADF;
                nf89[i] = f;
            }
            if ((int)(off + a3) > s->uring[idx].nfiles)
                s->uring[idx].nfiles = (int)(off + a3);
            for (i = 0; i < a3; i++) /* CVE phase99 */
                ukx_reg_slot_set99(k, idx, (int)(off + i),
                    nf89[i], nf89[i] >= 0
                    ? ukx_fd_stamp_gen_cve86(k, nf89[i])
                    : 0, NULL);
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
        case 13: case 15: { /* syscall_fail phase73:
            * REGISTER_FILES2(13)/REGISTER_BUFFERS2(15):
            * arg=io_uring_rsrc_register {u32 nr; u32 flags;
            * u64 resv2; u64 data; u64 tags} (32B),
            * nr_args 须为 sizeof=32 (liburing 口径)。
            * flags 仅 SPARSE(1) (仅 files2: data 不读,
            * nr 槽全 -1 稀疏表供 direct descriptor;
            * buffers2 带 SPARSE -EINVAL), resv2 非零/
            * nr 0 或 >64/未知 flags -EINVAL; tags 非零
            * 为 u64[nr] 逐槽登记, 为零清 tag; data
            * files 为 s32 fd[nr] (-1 空槽, 其余须真 fd
            * 否则 -EBADF), buffers 为 iovec[nr] 区间须
            * 在 guest 内存否则 -EFAULT。整表先校验后
            * 提交, 失败不半登记 (旧表保留)。坏指针
            * -EFAULT。只放行不变。 */
            uint8_t v[32]; uint32_t nr, rflags, i;
            uint64_t data, tags;
            int32_t nf[64]; uint64_t nb[64][2], nt[64];
            if (a3 != 32) return -UK_EINVAL;
            if (ukx_gread(k, a2, v, 32)) return -UK_EFAULT;
            memcpy(&nr, v, 4); memcpy(&rflags, v + 4, 4);
            memcpy(&data, v + 16, 8); memcpy(&tags, v + 24, 8);
            if (ukx_get64(v, 8)) return -UK_EINVAL; /* resv2 */
            if (!nr || nr > 64) return -UK_EINVAL;
            if (rflags & ~1u) return -UK_EINVAL;
            if (opcode == 15 && rflags) return -UK_EINVAL;
            memset(nt, 0, sizeof(nt));
            if (tags) {
                if (tags > UK_MEM) return -UK_EFAULT;
                for (i = 0; i < nr; i++) {
                    uint8_t tv[8];
                    if (ukx_gread(k, (uint32_t)tags + i * 8, tv, 8))
                        return -UK_EFAULT;
                    nt[i] = ukx_get64(tv, 0);
                }
            }
            if (opcode == 13) {
                if (rflags & 1u) {
                    for (i = 0; i < nr; i++) nf[i] = -1;
                } else {
                    if (data > UK_MEM) return -UK_EFAULT;
                    for (i = 0; i < nr; i++) {
                        int32_t f = (int32_t)ukx_rd32(
                            k, (uint32_t)data + i * 4);
                        if (f < -1) return -UK_EINVAL;
                        if (f >= 0 && (f >= (int32_t)UK_NFD ||
                                       !k->fds[f].used))
                            return -UK_EBADF;
                        nf[i] = f;
                    }
                }
                memcpy(s->uring[idx].file_tags, nt, sizeof(nt));
                /* CVE phase99: 同 REGISTER_FILES 整表口径 */
                { int oldn99 = s->uring[idx].nfiles;
                  if ((int)nr > oldn99)
                      s->uring[idx].nfiles = (int)nr;
                  for (i = 0; i < nr; i++)
                      ukx_reg_slot_set99(k, idx, (int)i,
                          nf[i], nf[i] >= 0
                          ? ukx_fd_stamp_gen_cve86(k, nf[i])
                          : 0, NULL);
                  for (i = nr; i < (uint32_t)oldn99 && i < 64;
                       i++)
                      ukx_reg_slot_clear99(k, idx, (int)i);
                  s->uring[idx].nfiles = (int)nr; }
            } else {
                if (data > UK_MEM) return -UK_EFAULT;
                for (i = 0; i < nr; i++) {
                    uint8_t iv[16];
                    if (ukx_gread(k, (uint32_t)data + i * 16, iv, 16))
                        return -UK_EFAULT;
                    nb[i][0] = ukx_get64(iv, 0);
                    nb[i][1] = ukx_get64(iv, 8);
                    if (nb[i][0] > UK_MEM ||
                        nb[i][1] > UK_MEM - nb[i][0])
                        return -UK_EFAULT;
                }
                memcpy(s->uring[idx].buffers, nb, sizeof(nb));
                memcpy(s->uring[idx].buf_tags, nt, sizeof(nt));
                s->uring[idx].nbuffers = nr;
            }
            return 0; }
        case 14: case 16: { /* syscall_fail phase73:
            * REGISTER_FILES_UPDATE2(14)/BUFFERS_UPDATE(16):
            * arg=io_uring_rsrc_update2 {u32 offset; u32
            * resv; u64 data; u64 tags; u32 nr; u32 resv2}
            * (32B), nr_args 须 32。offset+nr 不得超已
            * 注册表长 (files nfiles/buffers nbuffers)
            * 否则 -EINVAL; resv/resv2 非零 -EINVAL。
            * files data 为 s32[nr]: -2 SKIP 跳过该槽
            * (文件与 tag 均不动), -1 清空槽, 其余须
            * 真 fd 否则 -EBADF; buffers data 为
            * iovec[nr] 区间校验同注册面。tags 非零逐槽
            * 更新 (SKIP 槽除外), 为零清被更新槽 tag。
            * 整批先校验后提交, 失败不半更新。成功回
            * nr。只放行不变。 */
            uint8_t v[32]; uint32_t off, nr, i, tablen;
            uint64_t data, tags;
            int32_t nf[64]; uint64_t nb[64][2], nt[64];
            if (a3 != 32) return -UK_EINVAL;
            if (ukx_gread(k, a2, v, 32)) return -UK_EFAULT;
            memcpy(&off, v, 4); memcpy(&data, v + 8, 8);
            memcpy(&tags, v + 16, 8); memcpy(&nr, v + 24, 4);
            if (ukx_rd32(k, a2 + 4) || ukx_rd32(k, a2 + 28))
                return -UK_EINVAL; /* resv/resv2 */
            tablen = opcode == 14 ?
                (uint32_t)s->uring[idx].nfiles :
                s->uring[idx].nbuffers;
            if (!nr || off > tablen || nr > tablen - off)
                return -UK_EINVAL;
            if (data > UK_MEM) return -UK_EFAULT;
            memset(nt, 0, sizeof(nt));
            if (tags) {
                if (tags > UK_MEM) return -UK_EFAULT;
                for (i = 0; i < nr; i++) {
                    uint8_t tv[8];
                    if (ukx_gread(k, (uint32_t)tags + i * 8, tv, 8))
                        return -UK_EFAULT;
                    nt[i] = ukx_get64(tv, 0);
                }
            }
            if (opcode == 14) {
                for (i = 0; i < nr; i++) {
                    int32_t f = (int32_t)ukx_rd32(
                        k, (uint32_t)data + i * 4);
                    if (f < -2) return -UK_EINVAL;
                    if (f >= 0 && (f >= (int32_t)UK_NFD ||
                                   !k->fds[f].used))
                        return -UK_EBADF;
                    nf[i] = f;
                }
                for (i = 0; i < nr; i++) {
                    if (nf[i] == -2) continue; /* SKIP */
                    ukx_reg_slot_set99(k, idx, (int)(off + i),
                        nf[i], nf[i] >= 0
                        ? ukx_fd_stamp_gen_cve86(k, nf[i])
                        : 0, NULL); /* CVE phase99 */
                    s->uring[idx].file_tags[off + i] = nt[i];
                }
            } else {
                for (i = 0; i < nr; i++) {
                    uint8_t iv[16];
                    if (ukx_gread(k, (uint32_t)data + i * 16, iv, 16))
                        return -UK_EFAULT;
                    nb[i][0] = ukx_get64(iv, 0);
                    nb[i][1] = ukx_get64(iv, 8);
                    if (nb[i][0] > UK_MEM ||
                        nb[i][1] > UK_MEM - nb[i][0])
                        return -UK_EFAULT;
                }
                for (i = 0; i < nr; i++) {
                    s->uring[idx].buffers[off + i][0] = nb[i][0];
                    s->uring[idx].buffers[off + i][1] = nb[i][1];
                    s->uring[idx].buf_tags[off + i] = nt[i];
                }
            }
            return (int32_t)nr; }
        case 20: case 21: { /* syscall_fail phase56:
            REGISTER_RING_FDS/UNREGISTER_RING_FDS。arg 为
            io_uring_rsrc_update 数组 {u32 offset; s32 resv;
            u64 data} x nr_args; 登记 data 为环 fd, offset
            -1 分配最低空位并回写, 显式 offset <16 且空闲
            (占用 EBUSY), 每任务至多 16; 注销只认 offset
            (未登记 EINVAL)。成功回 nr_args。登记持有
            uring ref (关真 fd 注册面仍可用), 注销释放。
            resv 非零/data 非环 fd 分别 EINVAL/EBADF,
            坏指针 EFAULT。只放行不变。 */
            uint32_t i, tid = ukx_ringfd_tid(k);
            if (!a3 || a3 > 16) return -UK_EINVAL;
            for (i = 0; i < a3; i++) {
                uint8_t v[16]; uint32_t off; int32_t resv;
                uint64_t data; int j, slot = -1;
                if (ukx_gread(k, a2 + i * 16, v, 16))
                    return -UK_EFAULT;
                memcpy(&off, v, 4); memcpy(&resv, v + 4, 4);
                memcpy(&data, v + 8, 8);
                if (resv) return -UK_EINVAL;
                if (opcode == 21) { /* phase57: bit31 剥离后判定 */
                    for (j = 0; j < 256; j++)
                        if (s->ringfds[j].used &&
                            s->ringfds[j].pid == k->cur_pid &&
                            s->ringfds[j].tid == tid &&
                            s->ringfds[j].off == off) slot = j;
                    if (slot < 0) return -UK_EINVAL;
                    if (--s->uring[s->ringfds[slot].idx].ref <= 0)
                        s->uring[s->ringfds[slot].idx].used = 0;
                    s->ringfds[slot].used = 0;
                    continue;
                }
                if (data >= UK_NFD || !k->fds[data].used ||
                    k->fds[data].kind != UK_FD_IOURING)
                    return -UK_EBADF;
                if (off == 0xffffffffu) {
                    uint32_t o;
                    for (o = 0; o < 16 && slot < 0; o++)
                        if (ukx_ringfd_lookup(k, o) < 0) {
                            off = o;
                            for (j = 0; j < 256; j++)
                                if (!s->ringfds[j].used)
                                    { slot = j; break; }
                        }
                    if (slot < 0) return -UK_ENOSPC;
                } else {
                    if (off >= 16) return -UK_EINVAL;
                    if (ukx_ringfd_lookup(k, off) >= 0)
                        return -UK_EBUSY;
                    for (j = 0; j < 256; j++)
                        if (!s->ringfds[j].used) { slot = j; break; }
                    if (slot < 0) return -UK_ENOSPC;
                }
                s->ringfds[slot].used = 1;
                s->ringfds[slot].pid = k->cur_pid;
                s->ringfds[slot].tid = tid;
                s->ringfds[slot].off = off;
                s->ringfds[slot].idx = k->fds[data].obj;
                s->uring[s->ringfds[slot].idx].ref++;
                uk_put32(v, 0, off);
                if (ukx_gwrite(k, a2 + i * 16, v, 4))
                    return -UK_EFAULT;
            }
            return (int32_t)a3; }
        case 11: { /* syscall_fail phase62:
            * REGISTER_RESTRICTIONS。仅 R_DISABLED 未启用
            * 期可注册 (非 disabled/已启用 -EBADFD 77),
            * 单次 (重复 -EBUSY 16); arg 为
            * io_uring_restriction[16B] 数组 {u16 opcode;
            * u8 val; u8 resv; u32 resv2[3]}, nr_args 上界
            * 132 (模型: 4+64+64); opcode 0=REGISTER_OP
            * 1=SQE_OP 2=FLAGS_ALLOWED 3=FLAGS_REQUIRED,
            * val 越界/未知 opcode EINVAL 且整表回滚不
            * 登记 (可重注册), 坏指针 EFAULT; flags 两面
            * 赋值末胜。执法见 enter/register 入口。 */
            uint64_t reg_ops = 0, sqe_ops = 0; uint32_t i;
            uint8_t fa = 0, fr = 0;
            if (s->uring[idx].enabled) return -77; /* EBADFD */
            if (s->uring[idx].restr_registered)
                return -16; /* -EBUSY */
            if (!a2 || a3 > 132) return -UK_EINVAL;
            for (i = 0; i < a3; i++) {
                uint8_t v[16]; uint16_t rop;
                if (ukx_gread(k, a2 + i * 16, v, 16))
                    return -UK_EFAULT;
                memcpy(&rop, v, 2);
                switch (rop) {
                case 0:
                    if (v[2] >= 64) return -UK_EINVAL;
                    reg_ops |= 1ull << v[2]; break;
                case 1:
                    if (v[2] >= 64) return -UK_EINVAL;
                    sqe_ops |= 1ull << v[2]; break;
                case 2: fa = v[2]; break;
                case 3: fr = v[2]; break;
                default: return -UK_EINVAL;
                }
            }
            s->uring[idx].restr_reg_ops = reg_ops;
            s->uring[idx].restr_sqe_ops = sqe_ops;
            s->uring[idx].restr_flags_allowed = fa;
            s->uring[idx].restr_flags_required = fr;
            s->uring[idx].restr_registered = 1;
            return 0; }
        case 12: { /* phase60: ENABLE_RINGS。R_DISABLED
            * 环启用迁移; phase61: 已启用/非 disabled 环
            * -EBADFD(77) (man io_uring_register 确证,
            * 销 phase60 EINVAL 模型口径), arg/nr_args
            * 须 NULL/0 否则 EINVAL; 启用后 WAIT_ARG 区
            * 不可再注册 (固定终身)。只放行不变。 */
            if (a2 || a3) return -UK_EINVAL;
            if (s->uring[idx].enabled) return -77;
            s->uring[idx].enabled = 1;
            return 0; }
        case 34: { /* intercept phase109 编号纠正:
            * REGISTER_MEM_REGION 上游 34 (phase60
            * 实现误挂 33)。
            * arg=io_uring_mem_region_reg {u64 region_uptr;
            * u64 flags; u64 resv[2]}, flags 须
            * IORING_MEM_REGION_REG_WAIT_ARG(1) 且环在
            * R_DISABLED 未启用期, resv 清零, nr_args=1;
            * region_desc 64B {u64 user_addr; u64 size;
            * u32 flags=TYPE_USER(1); u32 id=0; u64
            * mmap_offset; u64 resv[4]} resv/id 清零,
            * size 为 64 倍数且 <=4096 (一页, man),
            * user_addr 8 对齐且全在 guest 内存。重复
            * 注册 EBUSY (区固定终身)。坏指针 EFAULT,
            * 形坏 EINVAL。只放行不变。 */
            uint8_t v[32], d[64];
            uint64_t uptr, rflags, uaddr, usize, moff;
            uint32_t dflags, did; int pi;
            if (a3 != 1) return -UK_EINVAL;
            if (ukx_gread(k, a2, v, 32)) return -UK_EFAULT;
            memcpy(&uptr, v, 8); memcpy(&rflags, v + 8, 8);
            if (rflags != 1) return -UK_EINVAL;
            for (pi = 16; pi < 32; pi++)
                if (v[pi]) return -UK_EINVAL;
            if (s->uring[idx].enabled) return -UK_EINVAL;
            if (s->uring[idx].wait_region_size)
                return -UK_EBUSY;
            if (uptr >> 32) return -UK_EFAULT;
            if (ukx_gread(k, (uint32_t)uptr, d, 64))
                return -UK_EFAULT;
            memcpy(&uaddr, d, 8); memcpy(&usize, d + 8, 8);
            memcpy(&dflags, d + 16, 4); memcpy(&did, d + 20, 4);
            memcpy(&moff, d + 24, 8);
            if (did || moff) return -UK_EINVAL;
            for (pi = 32; pi < 64; pi++)
                if (d[pi]) return -UK_EINVAL;
            if (!usize || usize > 4096 || (usize & 63))
                return -UK_EINVAL;
            if (dflags == 1) { /* TYPE_USER 用户区 */
                if ((uaddr & 7) || uaddr > UK_MEM ||
                    usize > UK_MEM - uaddr)
                    return -UK_EINVAL;
                s->uring[idx].wait_region = (uint32_t)uaddr;
                s->uring[idx].wait_region_size = (uint32_t)usize;
                s->uring[idx].wait_region_detached = 0; /* phase47 */
                s->uring[idx].wait_region_detached_pid = 0;
                s->uring[idx].wait_region_detached_npids = 0; /* phase77 */
                uk_wait_pin_clear78(k, idx); /* phase78 */
                return 0;
            }
            /* syscall_fail phase63: 内核分配区 (desc
             * flags 无 TYPE_USER, man io_uring_register
             * MEM_REGION): user_addr 须 0, 内核分配
             * guest 匿名页作等待区, desc 回填 id 与
             * mmap_offset (模型偏移 0x20000000), guest
             * 以 ring fd mmap 该偏移得同区真写
             * reg_wait, EXT_ARG_REG 同源消费。坏形
             * EINVAL 不半登记 (分配/回填先于提交)。
             * 只放行不变。 */
            if (dflags != 0 || uaddr) return -UK_EINVAL;
            /* SELinux 可执行机制 phase43: 内层只留 WRITE
             * (同 phase42 环面; 旧面 prot RW 在 RIE 下内层
             * READ 蕴含 EXEC 误记 process:execmem 且区
             * prot 落 RWX), 登记身份后恢复 RW。 */
            { int32_t kr = ukx_inner(k, 222, 0, 4096, 2,
                                     0x22, 0xffffffffu, 0);
              uint8_t wb[12];
              if (kr < 0) return kr;
              memset(wb, 0, sizeof(wb));
              uk_put32(wb, 0, 1); /* id */
              ukx_put64(wb, 4, 0x20000000u); /* mmap_offset */
              if (ukx_gwrite(k, (uint32_t)uptr + 20, wb, 12))
                  return -UK_EFAULT;
              s->uring[idx].wait_region = (uint32_t)kr;
              s->uring[idx].wait_region_size = (uint32_t)usize;
              s->uring[idx].wait_region_detached = 0; /* phase47 */
                s->uring[idx].wait_region_detached_pid = 0;
                s->uring[idx].wait_region_detached_npids = 0; /* phase77 */
                uk_wait_pin_clear78(k, idx); /* phase78 */
              s->uring[idx].wait_region_mmap_off = 0x20000000u;
              /* SELinux 可执行机制 phase42: 内核分配等待区
               * 同环文件身份 (guest 以 ring fd mmap 得同区,
               * 后续 mprotect 升执行评 file 面非 execmem,
               * maps 显 [io_uring]); TYPE_USER 用户区不标。 */
              { int mi;
                for (mi = 0; mi < UK_NMAP; mi++) {
                    uk_mmap_region *m = &k->maps[mi];
                    if (!m->used || m->addr != (uint32_t)kr)
                        continue;
                    m->devfile = 1; /* phase42 */
                    m->prot = 3; /* phase43: 内层 WRITE 后恢复 RW */
                    k->prot_dirty = 1;
                    snprintf(m->image_path,
                             sizeof(m->image_path),
                             "%s", "[io_uring]");
                    break;
                } }
              return 0; } }
        case 9: { /* syscall_fail phase67:
            * REGISTER_PERSONALITY。arg/nr_args 须 NULL/0,
            * 回新凭据 id (>0, 单调分配不即时复用, 每环
            * 至多 16 个在册, 满 -ENOSPC)。guest uid0
            * 单凭据快照面, SQE personality 引用见 exec。
            * 只放行不变。 */
            int pi, slot = -1;
            if (a2 || a3) return -UK_EINVAL;
            for (pi = 0; pi < 16; pi++)
                if (!s->uring[idx].pers_ids[pi]) { slot = pi; break; }
            if (slot < 0) return -UK_ENOSPC;
            if (++s->uring[idx].pers_next > 65535)
                s->uring[idx].pers_next = 1;
            s->uring[idx].pers_ids[slot] =
                s->uring[idx].pers_next;
            return s->uring[idx].pers_next; }
        case 10: { /* syscall_fail phase67:
            * UNREGISTER_PERSONALITY。arg 须 NULL, nr_args
            * 为待注销 id (liburing 口径); 未知/已注销
            * -EINVAL, 成功回 0 且该 id 的 SQE 此后
            * -EINVAL。只放行不变。 */
            int pi;
            if (a2 || !a3) return -UK_EINVAL;
            for (pi = 0; pi < 16; pi++)
                if (s->uring[idx].pers_ids[pi] == (int)a3) {
                    s->uring[idx].pers_ids[pi] = 0;
                    return 0;
                }
            return -UK_EINVAL; }
        case 17: { /* syscall_fail phase74:
            * REGISTER_IOWQ_AFF。arg=cpu_set_t 字节面,
            * nr_args=字节数 (liburing 口径); 1..128
            * (1024 cpu 模型上界), 至少一位 set 否则
            * -EINVAL (真内核须与 possible cpu 相交),
            * 坏指针 -EFAULT; 重注册整表替换, 失败不
            * 半登记旧表保留。只放行不变。 */
            uint8_t aff[128]; uint32_t i; int any = 0;
            if (!a3 || a3 > 128) return -UK_EINVAL;
            if (ukx_gread(k, a2, aff, a3)) return -UK_EFAULT;
            for (i = 0; i < a3; i++) if (aff[i]) any = 1;
            if (!any) return -UK_EINVAL;
            memset(s->uring[idx].iowq_aff, 0, 128);
            memcpy(s->uring[idx].iowq_aff, aff, a3);
            s->uring[idx].iowq_aff_size = a3;
            s->uring[idx].iowq_aff_set = 1;
            return 0; }
        case 18: { /* syscall_fail phase74:
            * UNREGISTER_IOWQ_AFF。arg/nr_args 须
            * NULL/0 否则 -EINVAL; 清亲和登记,
            * 未注册时幂等回 0。只放行不变。 */
            if (a2 || a3) return -UK_EINVAL;
            memset(s->uring[idx].iowq_aff, 0, 128);
            s->uring[idx].iowq_aff_size = 0;
            s->uring[idx].iowq_aff_set = 0;
            return 0; }
        case 19: { /* syscall_fail phase74:
            * REGISTER_IOWQ_MAX_WORKERS。arg=u32[2]
            * {bound, unbound}, nr_args 须 2
            * (liburing 口径); 值 0=不改仅查询, >0
            * 设新上限 (模型上界 4096, 超 -EINVAL
            * 且整批不半设); 成功把旧有效值回写
            * arg (真内核同口径), 未设过回模型缺省
            * bound 4/unbound 16。坏指针 -EFAULT。
            * 只放行不变。 */
            uint8_t v[8]; uint32_t nv[2], ov[2]; int i;
            static const uint32_t def74[2] = { 4, 16 };
            if (a3 != 2) return -UK_EINVAL;
            if (ukx_gread(k, a2, v, 8)) return -UK_EFAULT;
            memcpy(nv, v, 8);
            for (i = 0; i < 2; i++) {
                if (nv[i] > 4096) return -UK_EINVAL;
                ov[i] = s->uring[idx].iowq_max[i] ?
                        s->uring[idx].iowq_max[i] : def74[i];
            }
            for (i = 0; i < 2; i++)
                if (nv[i]) s->uring[idx].iowq_max[i] = nv[i];
            memcpy(v, ov, 8);
            if (ukx_gwrite(k, a2, v, 8)) return -UK_EFAULT;
            return 0; }
        case 22: { /* syscall_fail phase84:
            * REGISTER_PBUF_RING。arg=io_uring_buf_reg
            * {u64 ring_addr; u32 ring_entries; u16 bgid;
            * u16 flags; u64 resv[3]} (40B), nr_args=1。
            * entries 须 2 的幂 1..32768, ring_addr 页对齐
            * 且环区可写, flags 非零 (IOU_PBUF_RING_MMAP
            * 内核分配面未建) /resv 非零响亮 -EINVAL,
            * bgid 重复 -EEXIST, 组表满 (4/环模型上界)
            * -ENOSPC。head 归零。只放行不变。 */
            uint8_t v[40]; uint64_t ring84; uint32_t ent84;
            uint16_t bgid84, fl84; int i84, slot84 = -1;
            if (a3 != 1) return -UK_EINVAL;
            if (ukx_gread(k, a2, v, 40)) return -UK_EFAULT;
            memcpy(&ring84, v, 8); memcpy(&ent84, v + 8, 4);
            memcpy(&bgid84, v + 12, 2); memcpy(&fl84, v + 14, 2);
            if (fl84 || memcmp(v + 16, "\0\0\0\0\0\0\0\0"
                               "\0\0\0\0\0\0\0\0"
                               "\0\0\0\0\0\0\0\0", 24))
                return -UK_EINVAL;
            if (!ent84 || ent84 > 32768 || (ent84 & (ent84 - 1)))
                return -UK_EINVAL;
            if (!ring84 || (ring84 & 4095) || ring84 > UK_MEM ||
                uk_mem_check(k, (uint32_t)ring84, ent84 * 16, 2))
                return -UK_EINVAL;
            for (i84 = 0; i84 < 4; i84++) {
                if (s->uring[idx].pbuf84[i84].used &&
                    s->uring[idx].pbuf84[i84].bgid == bgid84)
                    return -UK_EEXIST;
                if (!s->uring[idx].pbuf84[i84].used && slot84 < 0)
                    slot84 = i84;
            }
            if (slot84 < 0) return -28; /* -ENOSPC */
            s->uring[idx].pbuf84[slot84].used = 1;
            s->uring[idx].pbuf84[slot84].bgid = bgid84;
            s->uring[idx].pbuf84[slot84].head = 0;
            s->uring[idx].pbuf84[slot84].ring_addr =
                (uint32_t)ring84;
            s->uring[idx].pbuf84[slot84].entries = ent84;
            return 0; }
        case 23: { /* syscall_fail phase84:
            * UNREGISTER_PBUF_RING。arg 同 buf_reg, 只认
            * bgid; 组不存在 -EINVAL, 成功真删登记 (武装
            * multishot 下 enter 服务时 -ENOBUFS 终局)。 */
            uint8_t v[40]; uint16_t bgid84; int i84;
            if (a3 != 1) return -UK_EINVAL;
            if (ukx_gread(k, a2, v, 40)) return -UK_EFAULT;
            memcpy(&bgid84, v + 12, 2);
            i84 = ukx_pbuf84_find(k, idx, bgid84);
            if (i84 < 0) return -UK_EINVAL;
            s->uring[idx].pbuf84[i84].used = 0;
            return 0; }
        case 26: { /* syscall_fail phase84:
            * REGISTER_PBUF_STATUS。arg=io_uring_buf_status
            * {u32 buf_group; u32 head; u32 resv[8]} (40B),
            * nr_args=1; 组不存在 -EINVAL, head 回宿主侧
            * 消费计数。只放行不变。 */
            uint8_t v[40]; uint32_t bgid84; int i84;
            if (a3 != 1) return -UK_EINVAL;
            if (ukx_gread(k, a2, v, 40)) return -UK_EFAULT;
            memcpy(&bgid84, v, 4);
            if (bgid84 > 0xffffu) return -UK_EINVAL;
            i84 = ukx_pbuf84_find(k, idx, (uint16_t)bgid84);
            if (i84 < 0) return -UK_EINVAL;
            uk_put32(v, 4, s->uring[idx].pbuf84[i84].head);
            if (ukx_gwrite(k, a2 + 4, v + 4, 4))
                return -UK_EFAULT;
            return 0; }
        case 24: { /* syscall_fail phase85:
            * REGISTER_SYNC_CANCEL。arg=io_uring_sync_
            * cancel_reg {u64 addr; s32 fd; u32 flags;
            * timespec timeout; u8 opcode; u8 pad[7];
            * u64 pad2[3]} (64B), nr_args=1; pad/pad2
            * 非零/timeout 坏形 -EINVAL, 键面同
            * ukx_cancel85; 被取消武装逐个投终局 CQE
            * -ECANCELED (cq head/tail/mask 现读现写,
            * NODROP 暂存同口径, eventfd 计数同步),
            * 回 0 (取消 >=1) / -ENOENT (无匹配)。
            * 同步面无等待, timeout 只校验不休眠
            * (武装取消即时完成, 登记)。只放行。 */
            uint8_t v[64]; uint64_t addr85; int32_t fd85;
            uint32_t fl85; int64_t sec85, nsec85;
            uint64_t cud85[28] /* intercept phase118 */; int32_t nc85; int j85; /* phase87 */
            uint32_t cq_head85, cq_tail85, cq_mask85;
            if (a3 != 1) return -UK_EINVAL;
            if (ukx_gread(k, a2, v, 64)) return -UK_EFAULT;
            memcpy(&addr85, v, 8); memcpy(&fd85, v + 8, 4);
            memcpy(&fl85, v + 12, 4);
            memcpy(&sec85, v + 16, 8);
            memcpy(&nsec85, v + 24, 8);
            if (sec85 < 0 || nsec85 < 0 ||
                nsec85 >= 1000000000) return -UK_EINVAL;
            for (j85 = 33; j85 < 64; j85++)
                if (v[j85]) return -UK_EINVAL;
            if (!s->uring[idx].cq_ring || !s->uring[idx].sq_ring)
                return -UK_EINVAL;
            nc85 = ukx_cancel85(k, idx, addr85, fd85, fl85,
                                v[32], cud85);
            if (nc85 < 0) return nc85;
            if (!nc85) return -UK_ENOENT;
            cq_head85 = ukx_rd32(k, s->uring[idx].cq_ring + 0);
            cq_tail85 = ukx_rd32(k, s->uring[idx].cq_ring + 4);
            cq_mask85 = ukx_rd32(k, s->uring[idx].cq_ring + 8);
            for (j85 = 0; j85 < nc85; j85++)
                if (ukx_cqe_post84(k, idx, cq_head85,
                        &cq_tail85, cq_mask85, cud85[j85],
                        -125, 0))
                    return -UK_EFAULT;
            ukx_wr32(k, s->uring[idx].cq_ring + 4, cq_tail85);
            if (s->uring[idx].eventfd_obj >= 0 &&
                s->uring[idx].eventfd_obj < UK_NEVENTFD &&
                k->eventfds[s->uring[idx].eventfd_obj].used) {
                k->eventfds[s->uring[idx].eventfd_obj]
                    .counter += nc85;
                k->eventfds[s->uring[idx].eventfd_obj].gen++;
            }
            return 0; }
        case 27: case 28: { /* intercept phase104:
            * REGISTER_NAPI(27)/UNREGISTER_NAPI(28)。
            * arg=io_uring_napi {u32 busy_poll_to; u8
            * prefer_busy_poll; u8 pad[3]; u64 resv}
            * (16B), nr_args=1, 仅 IOPOLL 环否则
            * -EINVAL (man); pad/resv 非零 -EINVAL
            * (注销面入参内容不查, 只回写); busy_poll_to
            * 钳 10000us (真内核 min 口径), prefer 布尔化;
            * 成功回写此前设置 (未注册回 0/0), 注销清零
            * 幂等。回写失败 -EFAULT 不提交。真 NAPI
            * busy-loop 未建模, 设置账面登记。只放行。 */
            uint8_t v[16], prev[16]; uint32_t busy;
            if (a3 != 1) return -UK_EINVAL;
            if (!(s->uring[idx].setup_flags & 1u))
                return -UK_EINVAL;
            if (ukx_gread(k, a2, v, 16)) return -UK_EFAULT;
            if (opcode == 27 &&
                (v[5] || v[6] || v[7] || ukx_get64(v, 8)))
                return -UK_EINVAL;
            memset(prev, 0, sizeof(prev));
            if (s->uring[idx].napi_set) {
                uk_put32(prev, 0,
                         s->uring[idx].napi_busy_poll_to);
                prev[4] = (uint8_t)s->uring[idx].napi_prefer;
            }
            if (ukx_gwrite(k, a2, prev, 16))
                return -UK_EFAULT;
            if (opcode == 27) {
                memcpy(&busy, v, 4);
                s->uring[idx].napi_busy_poll_to =
                    busy > 10000u ? 10000u : busy;
                s->uring[idx].napi_prefer = !!v[4];
                s->uring[idx].napi_set = 1;
            } else {
                s->uring[idx].napi_busy_poll_to = 0;
                s->uring[idx].napi_prefer = 0;
                s->uring[idx].napi_set = 0;
            }
            return 0; }
        case 29: { /* intercept phase104: REGISTER_CLOCK。
            * arg=io_uring_clock_register {u32 clockid;
            * u32 resv[3]} (16B), nr_args 须 0 (真内核
            * handler 口径), resv 非零 -EINVAL, clockid
            * 仅 CLOCK_MONOTONIC(1)/CLOCK_BOOTTIME(7)
            * 否则 -EINVAL。等待超时时钟账面登记; 本
            * 模型无挂起/休眠面, BOOTTIME 与 MONOTONIC
            * 无偏移差, 不冒充真时钟源切换。只放行。 */
            uint8_t v[16]; uint32_t cid;
            if (a3) return -UK_EINVAL;
            if (ukx_gread(k, a2, v, 16)) return -UK_EFAULT;
            if (ukx_rd32(k, a2 + 4) || ukx_rd32(k, a2 + 8) ||
                ukx_rd32(k, a2 + 12))
                return -UK_EINVAL;
            memcpy(&cid, v, 4);
            if (cid != 1 && cid != 7) return -UK_EINVAL;
            s->uring[idx].clockid104 = cid;
            return 0; }
        case 30: { /* intercept phase104:
            * REGISTER_CLONE_BUFFERS。arg=
            * io_uring_clone_buffers {u32 src_fd; u32
            * flags; u32 src_off; u32 dst_off; u32 nr;
            * u32 pad[3]} (32B), nr_args=1, pad 非零/
            * 未知 flags -EINVAL; flags SRC_REGISTERED
            * (1) 时 src_fd 为注册环 offset, DST_REPLACE
            * (2) 许克隆入已有表 (无之 dst 已有表
            * -EBUSY, 6.12 口径); src_off/dst_off/nr
            * 三零全表克隆, 否则 nr>0 且源/目标区间
            * 界内 (目标表上界 64); 自克隆 -EINVAL,
            * 坏 src -EBADF。buffers+buf_tags 整段拷贝,
            * 源注销不影响目标。整批先校验后提交。
            * 只放行不变。 */
            uint8_t v[32]; uint32_t srcfd, cflags, soff;
            uint32_t doff, cnr; int sidx, i104;
            if (a3 != 1) return -UK_EINVAL;
            if (ukx_gread(k, a2, v, 32)) return -UK_EFAULT;
            memcpy(&srcfd, v, 4); memcpy(&cflags, v + 4, 4);
            memcpy(&soff, v + 8, 4); memcpy(&doff, v + 12, 4);
            memcpy(&cnr, v + 16, 4);
            if (ukx_rd32(k, a2 + 20) || ukx_rd32(k, a2 + 24) ||
                ukx_rd32(k, a2 + 28))
                return -UK_EINVAL;
            if (cflags & ~3u) return -UK_EINVAL;
            if (cflags & 1u) {
                sidx = ukx_ringfd_lookup(k, srcfd);
                if (sidx < 0) return -UK_EBADF;
            } else {
                if (srcfd >= UK_NFD || !k->fds[srcfd].used ||
                    k->fds[srcfd].kind != UK_FD_IOURING)
                    return -UK_EBADF;
                sidx = k->fds[srcfd].obj;
            }
            if (sidx < 0 || sidx >= UK_NURING ||
                !s->uring[sidx].used)
                return -UK_EBADF;
            if (sidx == idx) return -UK_EINVAL;
            if (!soff && !doff && !cnr) {
                cnr = s->uring[sidx].nbuffers;
            } else {
                if (!cnr) return -UK_EINVAL;
                if (soff > s->uring[sidx].nbuffers ||
                    cnr > s->uring[sidx].nbuffers - soff)
                    return -UK_EINVAL;
            }
            if (doff > 64 || cnr > 64 - doff)
                return -UK_EINVAL;
            if (s->uring[idx].nbuffers && !(cflags & 2u))
                return -UK_EBUSY;
            for (i104 = 0; i104 < (int)cnr; i104++) {
                s->uring[idx].buffers[doff + i104][0] =
                    s->uring[sidx].buffers[soff + i104][0];
                s->uring[idx].buffers[doff + i104][1] =
                    s->uring[sidx].buffers[soff + i104][1];
                s->uring[idx].buf_tags[doff + i104] =
                    s->uring[sidx].buf_tags[soff + i104];
            }
            if (!soff && !doff &&
                cnr == s->uring[sidx].nbuffers &&
                (cflags & 2u))
                s->uring[idx].nbuffers = cnr;
            else if (doff + cnr > s->uring[idx].nbuffers)
                s->uring[idx].nbuffers = doff + cnr;
            return 0; }
        case 31: /* intercept phase105: SEND_MSG_RING
            * 盲 opcode, 带源环 fd 调用 -EINVAL (真面
            * 见入口 fd=-1 分支)。 */
            return -UK_EINVAL;
        case 32: /* intercept phase109: ZCRX_IFQ
            * 无 netdev hw rx 队列模型, 响亮 ENOTSUP
            * 不冒充注册成功。 */
            return -UK_ENOTSUP;
        case 35: /* intercept phase109: QUERY 环面 */
            return ukx_query109(k, a2, a3);
        case 36: case 37: /* intercept phase109:
            * ZCRX_CTRL/BPF_FILTER 无模型响亮 ENOTSUP */
            return -UK_ENOTSUP;
        case 33: { /* intercept phase109 编号纠正:
            * REGISTER_RESIZE_RINGS 上游 33
            * (intercept phase105 实现误挂 32)。arg=io_uring_params
            * (120B), sq_entries/cq_entries 为期望值
            * (0=保持现值), flags 仅 CQSIZE(8)/CLAMP
            * (16) 子集其余 -EINVAL; cq 期望非零须
            * CQSIZE (同 setup 口径), 无 CQSIZE 且 sq
            * 变更时 cq 按 sq*2 同步 (setup 缺省口径)。
            * 期望向上取 2 的幂, sq 上界 4096/cq 8192
            * (setup 同界), 超界无 CLAMP -EINVAL, 有
            * CLAMP 钳至上界。缩 cq 小于未读 CQE 数 /
            * 缩 sq 小于未消费 SQE 数 -EBUSY 不半改。
            * 成功更新状态与已 mmap 环头 mask/entries,
            * params 回写新 entries/setup flags 与
            * sq_off/cq_off (cq_base 按新 sq_entries
            * 重算, guest 须按新偏移重 mmap, 旧映射
            * 布局失效登记模型口径)。只放行不变。 */
            uint8_t v[120]; uint32_t nsq, ncq, rfl, cb105;
            int j105;
            if (a3 != 1) return -UK_EINVAL;
            if (ukx_gread(k, a2, v, 120)) return -UK_EFAULT;
            memcpy(&nsq, v, 4); memcpy(&ncq, v + 4, 4);
            memcpy(&rfl, v + 8, 4);
            if (rfl & ~(8u | 16u)) return -UK_EINVAL;
            if (ncq && !(rfl & 8u)) return -UK_EINVAL;
            if (!nsq) nsq = s->uring[idx].sq_entries;
            else { uint32_t p2 = 1;
                   while (p2 < nsq && p2 <= 4096u) p2 <<= 1;
                   nsq = p2; }
            if (nsq > 4096u) {
                if (!(rfl & 16u)) return -UK_EINVAL;
                nsq = 4096u;
            }
            if (!ncq)
                ncq = (rfl & 8u) ? s->uring[idx].cq_entries
                                  : nsq * 2u;
            else { uint32_t p2 = 1;
                   while (p2 < ncq && p2 <= 8192u) p2 <<= 1;
                   ncq = p2; }
            if (ncq > 8192u) {
                if (!(rfl & 16u)) return -UK_EINVAL;
                ncq = 8192u;
            }
            if (s->uring[idx].cq_ring &&
                ncq < ukx_rd32(k, s->uring[idx].cq_ring + 4) -
                      ukx_rd32(k, s->uring[idx].cq_ring))
                return -UK_EBUSY;
            if (s->uring[idx].sq_ring &&
                nsq < ukx_rd32(k, s->uring[idx].sq_ring + 4) -
                      ukx_rd32(k, s->uring[idx].sq_ring))
                return -UK_EBUSY;
            s->uring[idx].sq_entries = nsq;
            s->uring[idx].cq_entries = ncq;
            if (s->uring[idx].sq_ring) {
                ukx_wr32(k, s->uring[idx].sq_ring + 8, nsq - 1);
                ukx_wr32(k, s->uring[idx].sq_ring + 12, nsq);
            }
            if (s->uring[idx].cq_ring) {
                ukx_wr32(k, s->uring[idx].cq_ring + 8, ncq - 1);
                ukx_wr32(k, s->uring[idx].cq_ring + 12, ncq);
            }
            memset(v, 0, sizeof(v));
            uk_put32(v, 0, nsq); uk_put32(v, 4, ncq);
            uk_put32(v, 8, s->uring[idx].setup_flags);
            cb105 = (24u + nsq * 4u + 7u) & ~7u;
            for (j105 = 0; j105 < 7; j105++) {
                uk_put32(v, 40 + j105 * 4, (uint32_t)j105 * 4u);
                uk_put32(v, 80 + j105 * 4,
                         cb105 + (uint32_t)j105 * 4u);
            }
            if (ukx_gwrite(k, a2, v, 120)) return -UK_EFAULT;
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
