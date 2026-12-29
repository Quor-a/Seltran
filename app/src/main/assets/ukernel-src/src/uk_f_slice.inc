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
/* PID namespace 视图映射 (P0: tcsetpgrp EINVAL 根因):
 * --rootfs-boot 在 guest 内核态 unshare(CLONE_NEWPID) 后把 PID1 的
 * guest_pid 设为 1, 而进程表内部 pid/pgid/sid 与 tty.fg_pgrp/session
 * 仍以 1000 为基址 (内核内部 pid 唯一性不变)。getpid() 返回 guest_pid=1,
 * dash 开 job control 时把 1 传给 setpgid/tcsetpgrp, 内核若按内部 pid
 * 1000 校验便找不到进程组 -> EINVAL (Cannot set tty process group),
 * 而非 EPERM 权限拒绝。所有 guest 可见的 PID 输入/输出必须经此映射
 * 统一到 guest 视图, 使 PID1 的 pid==pgid==sid==1 且 tty 归属该 session。
 * 未启用 PID ns 时 guest_pid==pid, 映射恒等, 零行为变化。 */
static uint32_t uk_pid_to_guest(uk_kernel *k, uint32_t pid) {
    uk_proc *p = pid ? uk_proc_find(k, pid) : NULL;
    return p ? p->guest_pid : pid;
}
static uint32_t uk_guest_to_pid(uk_kernel *k, uint32_t gpid) {
    int i;
    for (i = 0; i < UK_NPROC; i++)
        if (k->procs[i].used && k->procs[i].guest_pid == gpid)
            return k->procs[i].pid;
    return gpid; /* 未命中原值返回, 交由调用方判 EINVAL/ESRCH */
}
static uk_proc *uk_cur_proc(uk_kernel *k) {
    uk_proc *p = uk_proc_find(k, k->cur_pid);
    return p ? p : &k->procs[0];
}
static void uk_fd_obj_ref(uk_kernel *k, uk_fd *f, int delta);
static int32_t uk_extra_read(uk_kernel *k, uint32_t fd, uint32_t buf,
                             uint32_t n); /* uk_sys_extra.inc */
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
    p->uid = k->uid; p->gid = k->gid;
    if (p->euid == 0 && k->uid) { p->euid = k->uid; uk_cap_sync_euid(p); }
    if (p->egid == 0 && k->gid) p->egid = k->gid;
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
    if (k->npw < 64) {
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
    for (i = 0; i < 64; i++)
        if (k->gthr[i].used && k->gthr[i].tid == ctx->tid &&
            k->gthr[i].pid) { ctx_pid = k->gthr[i].pid; break; }
    for (i = 0; i < k->npw; i++) {
        if (k->pend_wake[i].depth != k->run_depth ||
            (k->pend_wake[i].pid && k->pend_wake[i].pid != ctx_pid)) {
            k->pend_wake[w++] = k->pend_wake[i]; continue;
        }
        if (!have) { res = k->pend_wake[i].result; have = 1; }
        if (k->pend_wake[i].result == res && ctx->nwake < 64) {
            ctx->wake_results[ctx->nwake] = res;
            ctx->wake_tids[ctx->nwake++] = k->pend_wake[i].tid;
        } else k->pend_wake[w++] = k->pend_wake[i];
    }
    k->npw = w;
    if (have) ctx->wake_result = res;
}
static void uk_service_waiters(uk_kernel *k);
static void uk_sig_send(uk_kernel *k, uk_proc *p, int sig);
/* 墙钟单调 ms (ppoll/pselect/epoll waiter 超时判定; guest
 * clock_gettime 同为宿主墙钟, 两者同源)。 */
static int64_t uk_wall_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

/* ---- fd 对象引用 ---- */
static void uk_fd_obj_ref(uk_kernel *k, uk_fd *f, int delta) {
    if (f->kind >= 15 && f->kind <= 26) {
        uk_extra_fd_ref(k, f, delta);  /* 销账切片 fd kind */
    } else if (f->kind == UK_FD_SOCK || f->kind == UK_FD_EPOLL ||
        f->kind == UK_FD_EVENTFD) {
        uk_sock_fd_ref(k, f, delta);   /* 第十五阶段 C */
    } else if (f->kind == UK_FD_PIPE && f->obj >= 0 && f->obj < UK_NPIPE) {
        uk_pipe *pp = &k->pipes[f->obj];
        if ((f->flags & 3) == 1) pp->writers += delta;
        else pp->readers += delta;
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
            free(h->gen); h->gen = NULL; h->used = 0;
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
      for (fd = 0; fd < UK_NFD; fd++) {
          if (k->fds[fd].used) continue;
          if (fd < 3 && !(p->stdio_closed & (1u << fd))) continue;
          return fd;
      } }
    return -1;
}
static void uk_close_fd_at(uk_kernel *k, int fd) {
    uk_fd *f;
    if (fd < 0 || fd >= UK_NFD || !k->fds[fd].used) return;
    f = &k->fds[fd];
    if (f->kind == UK_FD_FILE && f->file < UK_NFILE)
        (void)uk_persist_sync_force(k, (int32_t)f->file); /* close 强制落上层 (大文件节流不 defer) */
    if (f->kind == UK_FD_BINDER) uk_binder_fd_close(k, (uint32_t)fd);
    if (f->kind == UK_FD_INPUT) k->input_grabbed = 0;
    if (f->kind == UK_FD_FILE && f->file < UK_NFILE &&
        k->files[f->file].flock_pid == uk_cur_proc(k)->pid) {
        k->files[f->file].flock_type = 0;   /* flock 随 fd 关闭释放 */
        k->files[f->file].flock_pid = 0;
    }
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
static void uk_sigframe_build(uint8_t *f, uk_proc *p, int sig,
                              const uk_arm64_thread_ctx *ctx,
                              int onstack, uint64_t restorer) {
    const uk_arm64_cpu_snapshot *s = &ctx->snap;
    uint32_t off = UK_SF_RESERVED;
    int i;
    (void)onstack;   /* 帧落点由投递方决定, uc_stack 见下 */
    memset(f, 0, UK_SIGFRAME_SIZE);
    /* siginfo: signo/errno/code=SI_USER/sender pid/uid */
    uk_put32(f, 0, (uint32_t)sig);
    uk_put32(f, 16, p->sig_sender_pid[sig]);
    uk_put32(f, 24, p->sig_sender_uid[sig]);
    /* ucontext: uc_stack / uc_sigmask (投递前 mask) */
    if (p->alt_sp) {
        uk_put64(f, 144, p->alt_sp);
        /* SS_ONSTACK 按中断 SP 是否在 altstack 内判定 (sas_ss_flags
         * 语义), 非按本帧是否落 altstack */
        uk_put32(f, 152, (ctx->sp > p->alt_sp &&
                          ctx->sp <= p->alt_sp + p->alt_size) ? 1u : 0u);
        uk_put64(f, 160, p->alt_size);
    } else uk_put32(f, 152, 2u);                   /* SS_DISABLE */
    uk_put64(f, UK_SF_SIGMASK, p->blocked);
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
    /* 唤醒阻塞中的目标 (读/wait/ppoll/pause) 以 EINTR 返回 */
    { int i;
      for (i = 0; i < UK_NWAIT; i++) {
          uk_waiter *w = &k->waiters[i];
          if (!w->used || w->pid != p->pid || w->kind == 6) continue;
          if (p->blocked & (1ull << (sig - 1))) continue;
          if (w->kind == 4 && sig == 17) continue; /* wait4 由子退出唤醒 */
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
/* 进程退出: zombie + SIGCHLD + 唤醒 wait4 + 关 fd + 子进程过继
 * init 收养 (uk_init_on_proc_exit: 孤儿/会话首领/自动回收)。 */
static void uk_proc_exit(uk_kernel *k, uk_proc *p, int status) {
    if (p->state == 3) return;
    uk_sig_frames_clear(p);
    p->state = 3; p->exit_status = status;
    uk_init_on_proc_exit(k, p);
    uk_extra_on_proc_exit(k, p->pid);
    uk_proc_close_fds(k, p, 0);
    { uk_proc *par = uk_proc_find(k, p->ppid);
      if (par && par->state != 3) uk_sig_send(k, par, 17); }
    uk_service_waiters(k);
}
/* waiter 服务: 数据/子进程状态就绪时 copy-out 并排队唤醒。 */
static void uk_service_waiters(uk_kernel *k) {
    int i;
    for (i = 0; i < UK_NWAIT; i++) {
        uk_waiter *w = &k->waiters[i];
        if (!w->used) continue;
        if (w->kind == 1 && w->obj >= 0 && w->obj < UK_NPIPE) {
            uk_pipe *pp = &k->pipes[w->obj];
            if (pp->len || pp->writers <= 0) {
                uint32_t n = uk_ring_get(pp->buf, UK_PIPE_CAP, &pp->head,
                                         &pp->len, w->mem + w->buf, w->len);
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
        } else if (w->kind == 4) {
            int j;
            for (j = 0; j < UK_NPROC; j++) {
                uk_proc *c = &k->procs[j];
                int st = -1;
                if (!c->used || c->ppid != w->pid) continue;
                if (w->wait_pid > 0 && (int32_t)c->pid != w->wait_pid) continue;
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
                    uk_wake_tid(k, w->tid, (int32_t)c->pid, w->depth, w->pid);
                    if (c->state == 3) c->used = 0;
                    w->used = 0;
                    break;
                }
            }
        } else if (w->kind == 10 || w->kind == 11) {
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
        } else if (w->kind == 5) {
            /* ppoll: 复查就绪 (用 waiter 所属进程 fd 表) */
            uk_proc *p = uk_proc_find(k, w->pid);
            uint32_t j, ready = 0;
            if (!p) { w->used = 0; continue; }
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
        w->deadline_ms = ((kind == 5 || kind == 10 || kind == 11) &&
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
/* slave 写: OPOST/ONLCR 后到 master (console 直达宿主 stdout)。 */
static int32_t uk_tty_slave_write(uk_kernel *k, uk_tty *t,
                                  const uint8_t *src, uint32_t n) {
    uint32_t i;
    for (i = 0; i < n; i++) {
        uint8_t c = src[i];
        if ((t->tio.oflag & UK_TC_OPOST) && (t->tio.oflag & UK_TC_ONLCR) &&
            c == '\n') {
            uint8_t cr = '\r';
            uk_tty_echo(k, t, &cr, 1);
        }
        uk_tty_echo(k, t, &c, 1);
    }
    uk_service_waiters(k);
    return (int32_t)n;
}
/* master 写 / console 输入: 行规程处理后入 slave 可读队列。 */
static void uk_tty_input(uk_kernel *k, uk_tty *t, const uint8_t *src, uint32_t n) {
    uint32_t i;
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
            if (t->tio.lflag & UK_TC_ECHO) uk_tty_echo(k, t, &c, 1);
            if (t->line_len < sizeof(t->linebuf))
                t->linebuf[t->line_len++] = c;
            if (c == '\n') {
                uk_ring_put(t->inq, sizeof(t->inq), &t->in_head,
                            &t->in_len, t->linebuf, t->line_len); t->in_gen++;
                t->line_len = 0;
                uk_service_waiters(k);
            }
        } else {
            if (t->tio.lflag & UK_TC_ECHO) uk_tty_echo(k, t, &c, 1);
            uk_ring_put(t->inq, sizeof(t->inq), &t->in_head,
                        &t->in_len, &c, 1); t->in_gen++;
            uk_service_waiters(k);
        }
    }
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
        t->raw_pos = i + 1;
        if (c == '\n' || c == 3 || c == 26 || c == 4 || c == 28) break;
        if (!(t->tio.lflag & UK_TC_ICANON)) break;  /* raw: 逐字节 */
    }
    uk_tty_input(k, t, t->raw + start, t->raw_pos - start);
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
    t->fg_pgrp = 1000; t->session = 1000;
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
static int uk_host_join(char *out, size_t cap, const char *base,
                        const char *path) {
    /* path 为已规范化绝对 guest 路径; base 为 host 目录 */
    if (!strcmp(path, "/"))
        return snprintf(out, cap, "%s", base) >= (int)cap ? -1 : 0;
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
        size_t best = 0;
        struct stat st;
        /* mount 最长前缀优先 (tmpfs mount 无 host 后端) */
        for (i = 0; i < UK_NMOUNT; i++) {
            size_t l;
            if (!k->mounts[i].used) continue;
            l = strlen(k->mounts[i].guest);
            if (l > best && !strncmp(cur, k->mounts[i].guest, l) &&
                (cur[l] == '/' || cur[l] == 0)) {
                if (k->mounts[i].is_tmpfs) return -2;
                base = k->mounts[i].host; rest = cur + l; best = l;
            }
        }
        if (!base) {
            char joined[1024];
            if (!strcmp(p->root_prefix, "/"))
                snprintf(joined, sizeof(joined), "%s", cur);
            else if (!strcmp(cur, "/"))
                snprintf(joined, sizeof(joined), "%s", p->root_prefix);
            else
                snprintf(joined, sizeof(joined), "%s%s", p->root_prefix, cur);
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
    if (!strcmp(p->root_prefix, "/"))
        snprintf(out, cap, "%s", guest);
    else if (!strcmp(guest, "/"))
        snprintf(out, cap, "%s", p->root_prefix);
    else
        snprintf(out, cap, "%s%s", p->root_prefix, guest);
}
/* memfs 符号链接跟随 (phase22, distro O_NOFOLLOW/O_PATH 面):
 * 沿 memfs 上层链接链解析最终 guest 路径。返回最终 memfs 条目
 * 下标 (>=0); -1 最终路径不在 memfs (cur 写最终 guest 路径,
 * 调用方查 rootfs/合成面); -2 ELOOP; -3 ENAMETOOLONG。 */
static int32_t uk_memfs_follow(uk_kernel *k, const char *guest,
                               char *cur, size_t cap) {
    int hop;
    if (snprintf(cur, cap, "%s", guest) >= (int)cap) return -3;
    for (hop = 0; hop < 8; hop++) {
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
                if (!strcmp(de->d_name, ".") || !strcmp(de->d_name, ".."))
                    continue;
                snprintf(child, sizeof(child), "%s/%s",
                         strcmp(guest, "/") ? guest : "", de->d_name);
                if (uk_persist_whiteouted(k, child)) continue;
                uk_dir_add(h, de->d_name, ty, (uint64_t)de->d_ino);
            }
            closedir(d);
        }
    }
    uk_memfs_path(k, guest, mpath, sizeof(mpath));
    gl = strlen(mpath);
    for (i = 0; i < UK_NFILE; i++) {
        const char *rest, *sl; char name[256]; size_t nl;
        if (!k->files[i].used) continue;
        if (strncmp(k->files[i].path, mpath, gl)) continue;
        rest = k->files[i].path + gl;
        if (!strcmp(mpath, "/")) rest = k->files[i].path + 1;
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
              mt == 0020000u ? 2 : mt == 0060000u ? 6 : 8, i + 2); }
    }
    if (!strcmp(guest, "/dev")) {
        uk_dir_add(h, "null", 2, 100); uk_dir_add(h, "zero", 2, 101);
        uk_dir_add(h, "full", 2, 102); uk_dir_add(h, "tty", 2, 103);
        uk_dir_add(h, "ptmx", 2, 104); uk_dir_add(h, "console", 2, 105);
        uk_dir_add(h, "pts", 4, 106);
        uk_dir_add(h, "stdin", 10, 107); uk_dir_add(h, "stdout", 10, 108);
        uk_dir_add(h, "stderr", 10, 109);
    }
    if (!strcmp(guest, "/proc")) {
        int j;
        uk_dir_add(h, "self", 10, 200);
        uk_dir_add(h, "version", 8, 201); uk_dir_add(h, "cmdline", 8, 202);
        uk_dir_add(h, "cpuinfo", 8, 203); uk_dir_add(h, "meminfo", 8, 204);
        uk_dir_add(h, "mounts", 8, 205); uk_dir_add(h, "uptime", 8, 206);
        uk_dir_add(h, "1", 4, 301); /* 模拟 PID1 init */
        for (j = 0; j < UK_NPROC; j++)
            if (k->procs[j].used && k->procs[j].state != 3) {
                char nm[16];
                snprintf(nm, sizeof(nm), "%u", k->procs[j].pid);
                uk_dir_add(h, nm, 4, 300 + k->procs[j].pid);
            }
    }
    if (!strcmp(guest, "/")) {
        uk_dir_add(h, "proc", 4, 400); uk_dir_add(h, "sys", 4, 401);
        uk_dir_add(h, "dev", 4, 402); uk_dir_add(h, "tmp", 4, 403);
    }
    { /* /proc/self/fd 与 /proc/<pid>/fd: 数值 fd 条目 (closefrom/ttyname) */
      const char *rest = NULL; uk_proc *q = NULL;
      if (!strcmp(guest, "/proc/self/fd")) q = uk_cur_proc(k);
      else if (!strncmp(guest, "/proc/", 6) &&
               (rest = strstr(guest + 6, "/fd")) && !rest[3])
          q = uk_proc_find(k, (uint32_t)atoi(guest + 6));
      if (q) {
          int j;
          uk_fd *tab = q->pid == k->cur_pid ? k->fds : q->fds;
          for (j = 0; j < UK_NFD; j++) if (tab[j].used) {
              char nm[16];
              snprintf(nm, sizeof(nm), "%d", j);
              uk_dir_add(h, nm, 10, 500 + (uint64_t)j);
          }
      } }
    uk_netview_dir_add(k, h, guest); /* 接线点 2/6: net/sys/etc 条目 */
}
/* procfs 生成内容 (open 时快照, <=8KiB)。返回长度或 -1 非生成文件。
 * 网络视图/DNS 面委托 uk_netview_gen (接线点 3/6)。 */
static int uk_procfs_gen(uk_kernel *k, const char *guest, char *out,
                         size_t cap) {
    uk_proc *p = uk_cur_proc(k);
    { int nv = uk_netview_gen(k, guest, out, cap);
      if (nv >= 0) return nv; }
    if (!strcmp(guest, "/proc/version"))
        return snprintf(out, cap,
            "Linux version %s-gki (ukernel) #1 SMP PREEMPT aarch64\n",
            k->prof ? k->prof->kernel : "0.0");
    if (!strcmp(guest, "/proc/cmdline"))
        return snprintf(out, cap, "ukernel rootfs=%s console=tty0\n",
                        k->rootfs_host[0] ? "overlay" : "memfs");
    if (!strcmp(guest, "/proc/cpuinfo"))
        return snprintf(out, cap,
            "processor\t: 0\nmodel name\t: ARMv8 Processor rev 0 (v8l)\n"
            "Features\t: fp asimd evtstrm aes pmull sha1 sha2 crc32 atomics\n"
            "CPU architecture: 8\nHardware\t: ukernel arm64-v8a\n");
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
        int n = snprintf(out, cap,
            "rootfs / rootfs rw 0 0\nproc /proc proc rw 0 0\n"
            "sysfs /sys sysfs rw 0 0\ndevpts /dev/pts devpts rw 0 0\n"
            "tmpfs /tmp tmpfs rw 0 0\n");
        int i;
        for (i = 0; i < UK_NMOUNT && n > 0 && (size_t)n < cap; i++)
            if (k->mounts[i].used)
                n += snprintf(out + n, cap - (size_t)n, "%s %s %s %s 0 0\n",
                    k->mounts[i].is_tmpfs ? "tmpfs" : k->mounts[i].host,
                    k->mounts[i].guest, k->mounts[i].fstype,
                    k->mounts[i].readonly ? "ro" : "rw");
        return n;
    }
    if (!strncmp(guest, "/proc/self/", 11) ||
        (guest[6] && strchr(guest + 6, '/') &&
         atoi(guest + 6) > 0)) {
        const char *leaf = strrchr(guest, '/') + 1;
        uint32_t pid = !strncmp(guest, "/proc/self/", 11)
                       ? p->pid : (uint32_t)atoi(guest + 6);
        uk_proc *q = uk_proc_find(k, pid);
        if (!q && pid == 1) { /* 模拟 PID1 init 生成面 */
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
        /* ① userns uid_map/gid_map 视图: guest 内核态自持身份映射。
         * CLONE_NEWUSER 后创建者在其 userns 内 uid0→guest uid0 (0 0 1),
         * 映射只对 guest 内核资源有效, 不动宿主 uid2000。 */
        if (!strcmp(leaf, "uid_map") || !strcmp(leaf, "gid_map"))
            return snprintf(out, cap, "0 0 1\n");
        if (!strcmp(leaf, "setgroups"))
            return snprintf(out, cap, "allow\n");
        if (!strcmp(leaf, "status"))
            return snprintf(out, cap,
                "Name:\t%s\nState:\t%s\nPid:\t%u\nPPid:\t%u\n"
                "Uid:\t%u\t%u\t%u\t%u\nGid:\t%u\t%u\t%u\t%u\n",
                q->comm, q->state == 2 ? "T (stopped)" :
                q->state == 3 ? "Z (zombie)" : "R (running)",
                q->pid, q->ppid ? q->ppid : 1,
                q->uid, q->euid, q->uid, q->uid,
                q->gid, q->egid, q->gid, q->gid);
        if (!strcmp(leaf, "cmdline"))
            return snprintf(out, cap, "%s", q->exe[0] ? q->exe : q->comm) + 1;
        if (!strcmp(leaf, "stat"))
            return snprintf(out, cap, "%u (%s) %c %u %u %u 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 0 0 0\n",
                q->pid, q->comm, q->state == 2 ? 'T' : q->state == 3 ? 'Z' : 'R',
                q->ppid ? q->ppid : 1, q->pgid, q->sid);
        return -1;
    }
    return -1;
}
static int uk_is_dir_guest(uk_kernel *k, const char *guest) {
    char mpath[UK_PATH_CAP], host[512]; int32_t fi; size_t gl; uint32_t i;
    if (uk_netview_is_dir(k, guest)) return 1; /* 接线点 4/6 */
    if (!strcmp(guest, "/") || !strcmp(guest, "/proc") ||
        !strcmp(guest, "/sys") || !strcmp(guest, "/dev") ||
        !strcmp(guest, "/dev/pts") || !strcmp(guest, "/tmp") ||
        !strcmp(guest, "/proc/self") || !strcmp(guest, "/proc/self/fd"))
        return 1;
    if (!strncmp(guest, "/proc/", 6) && atoi(guest + 6) > 0) {
        const char *rest = guest + 6;
        while (*rest >= '0' && *rest <= '9') rest++;
        if ((!*rest || !strcmp(rest, "/fd")) &&
            (uk_proc_find(k, (uint32_t)atoi(guest + 6)) ||
             atoi(guest + 6) == 1))
            return 1;
    }
    uk_memfs_path(k, guest, mpath, sizeof(mpath));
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
    } else if (!strncmp(guest, "/proc/", 6) && atoi(guest + 6) > 0) {
        const char *p = guest + 6;
        while (*p >= '0' && *p <= '9') p++;
        if (strncmp(p, "/fd/", 4)) return NULL;
        q = uk_proc_find(k, (uint32_t)atoi(guest + 6));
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
                 f->dev == 2 ? "/dev/full" : "/dev/null"); return 0;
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
        snprintf(out, cap, "/dev/uk_gpu"); return 0;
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
static int32_t uk_f_open(uk_kernel *k, const char *guest, uint32_t flags) {
    int fd = uk_alloc_fd(k);
    uk_fd *f;
    if (fd < 0) return -UK_ENOSPC;
    f = &k->fds[fd];
    { int srcfd; uk_proc *q = uk_proc_fd_parse(k, guest, &srcfd);
      if (q) {
          uk_fd *tab = uk_proc_fd_tab(k, q);
          if (!tab[srcfd].used) return -UK_ENOENT;
          /* O_DIRECTORY=0x10000 (phase21: 旧 0x4000 是 O_DIRECT) */
          if ((flags & 0x10000u) && tab[srcfd].kind != UK_FD_DIR)
              return -UK_ENOTDIR;
          *f = tab[srcfd];
          if (flags & 0x80000u) f->flags |= 0x80000u;
          else f->flags &= ~0x80000u;
          uk_fd_obj_ref(k, f, 1);
          if (f->ofd >= 0) k->ofds[f->ofd].ref++;
          return fd;
      } }
    /* 设备节点 */
    if (!strcmp(guest, "/dev/null") || !strcmp(guest, "/dev/zero") ||
        !strcmp(guest, "/dev/full")) {
        memset(f, 0, sizeof(*f));
        f->used = 1; f->kind = UK_FD_DEVNULL; f->flags = flags; f->ofd = -1;
        f->dev = !strcmp(guest, "/dev/zero") ? 1 :
                 !strcmp(guest, "/dev/full") ? 2 : 0;
        f->ctx = uk_label_for_path(k->pol, guest);
        f->gen = ++k->fd_gen_ctr;
        return fd;
    }
    if (!strcmp(guest, "/dev/ptmx")) {
        int i;
        for (i = 0; i < UK_NTTY; i++) if (!k->ttys[i].used) break;
        if (i == UK_NTTY) return -UK_ENOSPC;
        memset(&k->ttys[i], 0, sizeof(uk_tty));
        k->ttys[i].used = 1; k->ttys[i].locked = 1;
        k->ttys[i].master_open = 1; k->ttys[i].fg_pgrp = -1;
        uk_tty_default_tio(&k->ttys[i]);
        memset(f, 0, sizeof(*f));
        f->used = 1; f->kind = UK_FD_PTY_MASTER; f->obj = i;
        f->flags = flags | 2; f->ofd = -1;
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
        k->ttys[idx].slave_open++;
        if (p->ctty < 0 && p->sid == p->pid && !(flags & 0x100u)) {
            p->ctty = idx;
            if (k->ttys[idx].fg_pgrp < 0)
                k->ttys[idx].fg_pgrp = (int)p->pgid;
            k->ttys[idx].session = (int)p->sid;
        }
        memset(f, 0, sizeof(*f));
        f->used = 1; f->kind = UK_FD_PTY_SLAVE; f->obj = idx;
        f->flags = flags; f->ofd = -1;
        f->ctx = uk_label_for_path(k->pol, guest);
        f->gen = ++k->fd_gen_ctr;
        return fd;
    }
    if (!strcmp(guest, "/dev/tty") || !strcmp(guest, "/dev/console")) {
        uk_proc *p = uk_cur_proc(k);
        int idx = p->ctty >= 0 ? p->ctty : k->console_tty;
        if (idx < 0) return -UK_ENXIO;
        k->ttys[idx].slave_open++;
        memset(f, 0, sizeof(*f));
        f->used = 1; f->kind = UK_FD_PTY_SLAVE; f->obj = idx;
        f->flags = flags; f->ofd = -1;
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
      if (gl >= 0 && (flags & 0x10000u)) return -UK_ENOTDIR;
      if (gl >= 0 && !((flags & 3) && !strncmp(guest, "/etc/", 5))) {
          int hi = uk_hostfile_alloc(k, guest, "", -1, 0);
          if (hi < 0) return -UK_ENOSPC;
          k->hostfiles[hi].gen = (uint8_t *)xmalloc((size_t)gl + 1);
          memcpy(k->hostfiles[hi].gen, gen, (size_t)gl);
          k->hostfiles[hi].gen_len = (uint32_t)gl;
          memset(f, 0, sizeof(*f));
          f->used = 1; f->kind = UK_FD_HOSTFILE; f->obj = hi;
          f->flags = flags; f->ofd = -1;
          f->ctx = uk_label_for_path(k->pol, guest);
          f->gen = ++k->fd_gen_ctr;
          return fd;
      } }
    /* rootfs 最终分量符号链接 (phase22): O_NOFOLLOW(0x20000) 不跟随
     * 恒 ELOOP (带 O_DIRECTORY 为 ENOTDIR, 宿主实测); O_PATH|
     * O_NOFOLLOW 取链接本身 fd (copy-up 上层链接条目同源 fstat/
     * readlink; 带 O_DIRECTORY ENOTDIR); O_CREAT|O_EXCL 链接已存
     * (含悬空) EEXIST, 不建上层文件遮蔽。memfs 条目遮蔽时不走
     * 此面 (overlay 循环处理), whiteout 不复活。O_PATH 单独跟随
     * 目标同普通打开, 悬空 ENOENT 由下行路径判定。 */
    if ((flags & 0x20000u) ||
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
            if (flags & 0x10000u) return -UK_ENOTDIR;
            if (!(flags & 0x200000u)) return -UK_ELOOP;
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
        if (uk_host_resolve(k, guest, host, sizeof(host), 1) != 0)
            host[0] = 0;
        hi = uk_hostfile_alloc(k, guest, host, -1, 1);
        if (hi < 0) return -UK_ENOSPC;
        uk_dir_snapshot(k, &k->hostfiles[hi], guest);
        memset(f, 0, sizeof(*f));
        f->used = 1; f->kind = UK_FD_DIR; f->obj = hi;
        f->flags = flags; f->ofd = -1;
        f->ctx = uk_label_for_path(k->pol, guest);
        f->gen = ++k->fd_gen_ctr;
        return fd;
    }
    if (flags & 0x10000u) return -UK_ENOTDIR; /* O_DIRECTORY (phase21: 0x4000 是 O_DIRECT, 普通文件忽略该位) */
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
                      int32_t nf = uk_file_new(
                          k, mpath, uk_label_for_path(k->pol, cur));
                      if (nf < 0) return -UK_ENOSPC;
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
          if (mt == 0120000u && (flags & 0x20000u)) {
              /* memfs 链接 O_NOFOLLOW (phase22, 宿主实测口径):
               * O_CREAT|O_EXCL EEXIST; 带 O_DIRECTORY ENOTDIR;
               * O_PATH|O_NOFOLLOW 链接本身 fd; 其余 ELOOP。 */
              if ((flags & 0xc0u) == 0xc0u && !(flags & 0x200000u))
                  return -UK_EEXIST;
              if (flags & 0x10000u) return -UK_ENOTDIR;
              if (!(flags & 0x200000u)) return -UK_ELOOP;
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
              snprintf(cur, sizeof(cur), "%s", ncur);
              continue;
          }
          if (mt == 0 || mt == 0100000u) {
              if (!hop) return -100; /* 上层普通文件: openat memfs 路径 */
              /* 经上层符号链接到达: 直接构造 memfs fd (回落 openat
               * 会按原链接路径打开链接本身, 故不能返回 -100) */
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
          if (mt == 0040000u && hop) {
              char host[1024]; int hi;
              if (uk_host_resolve(k, cur, host, sizeof(host), 1) != 0)
                  host[0] = 0;
              hi = uk_hostfile_alloc(k, cur, host, -1, 1);
              if (hi < 0) return -UK_ENOSPC;
              uk_dir_snapshot(k, &k->hostfiles[hi], cur);
              memset(f, 0, sizeof(*f));
              f->used = 1; f->kind = UK_FD_DIR; f->obj = hi;
              f->flags = flags; f->ofd = -1;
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
          hfd = open(host, O_RDONLY);
          if (hfd < 0) return -UK_EACCES;
          hi = uk_hostfile_alloc(k, guest, host, hfd, 0);
          if (hi < 0) { close(hfd); return -UK_ENOSPC; }
          memset(f, 0, sizeof(*f));
          f->used = 1; f->kind = UK_FD_HOSTFILE; f->obj = hi;
          f->flags = flags; f->ofd = -1;
          f->ctx = uk_label_for_path(k->pol, guest);
          f->gen = ++k->fd_gen_ctr;
          return fd;
      }
      if (rc == 0 && stat(host, &st) == 0 && !S_ISREG(st.st_mode))
          return -UK_EINVAL;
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
        if (f->dev == 1) { memset(k->mem + buf, 0, n); return (int32_t)n; }
        return 0;
    case UK_FD_DIR: return -UK_EISDIR;
    case UK_FD_PIPE: {
        uk_pipe *pp = &k->pipes[f->obj];
        if ((f->flags & 3) == 1) return -UK_EBADF;
        if (pp->len) {
            uint32_t got = uk_ring_get(pp->buf, UK_PIPE_CAP, &pp->head,
                                       &pp->len, k->mem + buf, n);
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
        put = uk_ring_put(pp->buf, UK_PIPE_CAP, &pp->head, &pp->len,
                          k->mem + buf, n);
        if (put) pp->gen++;   /* epoll ET drain+refill 边沿 */
        uk_service_waiters(k);
        if (!put && n) {
            if (f->flags & 0x800u) return -UK_EAGAIN;
            /* 管道满阻塞写未建 waiter copy (登记): 返回 EAGAIN 由
             * guest 重试, 调度器会先跑读者。 */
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
        return uk_tty_slave_write(k, t, k->mem + buf, n);
    }
    case UK_FD_PTY_MASTER: {
        uk_tty *t = &k->ttys[f->obj];
        uk_tty_input(k, t, k->mem + buf, n);
        return (int32_t)n;
    }
    case UK_FD_HOSTFILE: return -UK_EROFS;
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
    if (!strcmp(guest, "/dev/null") || !strcmp(guest, "/dev/zero") ||
        !strcmp(guest, "/dev/full") || !strcmp(guest, "/dev/tty") ||
        !strcmp(guest, "/dev/ptmx") || !strncmp(guest, "/dev/pts/", 9)) {
        mode = 0020666u; have = 1;
        if (!strncmp(guest, "/dev/pts/", 9))
            ino = 0x1000u + (uint32_t)atoi(guest + 9); /* 与 fstat 同源 */
        uk_put64(st, 32, !strcmp(guest, "/dev/null") ? (1ull << 8) | 3 :
                 !strcmp(guest, "/dev/zero") ? (1ull << 8) | 5 :
                 !strcmp(guest, "/dev/full") ? (1ull << 8) | 7 :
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
            mode = !strncmp(guest, "/etc/", 5) ? 0100644u : 0100444u;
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
    if (f->kind >= 21 && f->kind <= 26)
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
      case 0x540fu: { /* TIOCGPGRP: 返回 guest PID ns 视图的前台进程组 */
          uint8_t v[4]; uk_put32(v, 0, uk_pid_to_guest(k, (uint32_t)t->fg_pgrp));
          return vm_write(k, arg, v, 4) ? -UK_EFAULT : 0; }
      case 0x5410u: { /* TIOCSPGRP */
          uint32_t pg, pg_internal;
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
          /* guest 传入 pgid 是 PID ns 视图值 (PID1=1), 映射回内核
           * 内部 pid 再校验进程组表; 否则 EINVAL (视图脱节而非权限拒绝)。 */
          pg_internal = uk_guest_to_pid(k, pg);
          if (!uk_proc_find(k, pg_internal)) {
              int i, found = 0;
              for (i = 0; i < UK_NPROC; i++)
                  if (k->procs[i].used && k->procs[i].pgid == pg_internal) found = 1;
              if (!found) return -UK_EINVAL;
          }
          t->fg_pgrp = (int)pg_internal;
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
          if (nfd < 0) return -UK_ENOSPC;
          t->slave_open++;
          memset(&k->fds[nfd], 0, sizeof(uk_fd));
          k->fds[nfd].used = 1; k->fds[nfd].kind = UK_FD_PTY_SLAVE;
          k->fds[nfd].obj = f->obj; k->fds[nfd].ofd = -1;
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
    int sig;
    for (sig = 1; sig <= 64; sig++) {
        uint64_t bit = 1ull << (sig - 1);
        if (!(p->pending & bit)) continue;
        if ((p->blocked & bit) && sig != 9 && sig != 19) continue;
        p->pending &= ~bit;
        if (sig == 18) continue;                    /* SIGCONT 已处理 */
        if (p->handler[sig] == 1 && sig != 9 && sig != 19) continue;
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
            uk_sigframe_build(frame, p, sig, ctx, onstack, restorer);
            memcpy(k->mem + frame_addr, frame, UK_SIGFRAME_SIZE);
            fr = &p->frames[p->frame_depth++];
            fr->used = 1; fr->sig = sig; fr->frame_addr = frame_addr;
            fr->mask = p->blocked; fr->snap = snap;
            p->blocked |= p->sa_mask[sig] |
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
        if (uk_sig_default_ignore(sig)) continue;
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
static int uk_f_str(uk_kernel *k, uint32_t addr, char *buf, size_t cap) {
    return vm_str(k, addr, buf, cap);   /* N3: -EFAULT/-ENAMETOOLONG 透传 */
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
        for (i = 0; i < UK_NPIPE; i++) if (!k->pipes[i].used) break;
        if (i == UK_NPIPE) return -UK_ENOSPC;
        rfd = uk_alloc_fd(k); if (rfd < 0) return -UK_ENOSPC;
        k->fds[rfd].used = 1; /* 占位防 wfd 同号 */
        wfd = uk_alloc_fd(k);
        if (wfd < 0) { k->fds[rfd].used = 0; return -UK_ENOSPC; }
        memset(&k->pipes[i], 0, sizeof(uk_pipe));
        k->pipes[i].used = 1; k->pipes[i].readers = 1; k->pipes[i].writers = 1;
        memset(&k->fds[rfd], 0, sizeof(uk_fd));
        memset(&k->fds[wfd], 0, sizeof(uk_fd));
        k->fds[rfd].used = 1; k->fds[rfd].kind = UK_FD_PIPE;
        k->fds[rfd].obj = i; k->fds[rfd].flags = a1; k->fds[rfd].ofd = -1;
        k->fds[wfd].used = 1; k->fds[wfd].kind = UK_FD_PIPE;
        k->fds[wfd].obj = i; k->fds[wfd].flags = a1 | 1; k->fds[wfd].ofd = -1;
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
        if (uk_is_dir_guest(k, path)) return -UK_EEXIST;
        if (uk_parent_missing(k, path)) return -UK_ENOENT;
        uk_memfs_path(k, path, mpath, sizeof(mpath));
        if (uk_file_find(k, mpath) >= 0) return -UK_EEXIST;
        if (!uk_persist_whiteouted(k, path) &&
            uk_persist_lower_exists(k, mpath)) return -UK_EEXIST;
        fi = uk_file_new(k, mpath, uk_label_for_path(k->pol, path));
        if (fi < 0) return -UK_ENOSPC;
        k->files[fi].mode = 0040000u | ((a2 & 0777) & ~k->umask_val);
        (void)uk_persist_sync_idx(k, fi); /* 上层目录 (清 whiteout) */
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
        snprintf(k->cwd, sizeof(k->cwd), "%s", path);
        uk_proc_save_fds(k);
        return 0;
    }
    case 50: { /* fchdir(fd) */
        if (a0 >= UK_NFD || !k->fds[a0].used) return -UK_EBADF;
        if (k->fds[a0].kind != UK_FD_DIR) return -UK_ENOTDIR;
        snprintf(k->cwd, sizeof(k->cwd), "%s",
                 k->hostfiles[k->fds[a0].obj].guest);
        uk_proc_save_fds(k);
        return 0;
    }
    /* ---- rootfs 加载器面: mount namespace / pivot_root 内核态语义 ----
     * Linux mount flags (asm-generic/mount_flags.h):
     * MS_RDONLY=1 MS_BIND=0x1000 MS_MOVE=0x2000 MS_REC=0x4000
     * MS_SHARED=0x100000 MS_PRIVATE=0x80000 MS_SLAVE=0x40000
     * MS_UNBINDABLE=0x20000; MNT_FORCE=1 MNT_DETACH=2。
     * 全部在 guest 内核态自持: CAP_SYS_ADMIN(21)/CAP_SYS_CHROOT(18) 由
     * guest root(uid0 全 41 caps) 校验, 不映射宿主 uid2000 真命名空间
     * (宿主无 CAP_SYS_ADMIN, 这正是 App 作为 rootfs 持有者的落点)。 */
    case 51: { /* chroot(path): 需 CAP_SYS_CHROOT */
        char joined[1024];
        if (!uk_cap_has(p, UK_CAP_SYS_CHROOT)) return -UK_EPERM;
        { int e_ = uk_f_str(k, a0, raw, sizeof(raw)); if (e_) return e_; }
        e = uk_resolve_path(k, (uint32_t)-100, raw, path, sizeof(path));
        if (e) return e;
        if (!uk_is_dir_guest(k, path)) return -UK_ENOENT;
        if (!strcmp(p->root_prefix, "/"))
            snprintf(joined, sizeof(joined), "%s", path);
        else
            snprintf(joined, sizeof(joined), "%s%s", p->root_prefix, path);
        if (strlen(joined) >= sizeof(p->root_prefix)) return -UK_ENAMETOOLONG;
        snprintf(p->root_prefix, sizeof(p->root_prefix), "%s", joined);
        snprintf(k->cwd, sizeof(k->cwd), "/");
        uk_proc_save_fds(k);
        uk_channel_arbitrate(UK_CD_DEVICE,
            UK_CH_BIT(UK_CH_HOST_DIRECT) | UK_CH_BIT(UK_CH_VIRTUAL),
            "chroot", path);
        return 0;
    }
    case 40: { /* mount(source, target, fstype, flags, data): 需 CAP_SYS_ADMIN */
        char src[UK_PATH_CAP], tgt[UK_PATH_CAP], fst[32]; int i;
        if (!uk_cap_has(p, UK_CAP_SYS_ADMIN)) return -UK_EPERM;
        { int e_ = uk_f_str(k, a1, raw, sizeof(raw)); if (e_) return e_; }
        e = uk_resolve_path(k, (uint32_t)-100, raw, tgt, sizeof(tgt));
        if (e) return e;
        if (!uk_is_dir_guest(k, tgt)) return -UK_ENOENT;
        fst[0] = 0; src[0] = 0;
        /* N3: source/fstype NULL 合法 (部分 flags), 非空坏指针 EFAULT */
        if (a2) { int e_ = uk_f_str(k, a2, fst, sizeof(fst)); if (e_) return e_; }
        if (a0) { int e_ = uk_f_str(k, a0, src, sizeof(src)); if (e_) return e_; }
        /* 传播标记单独变更 (MS_SHARED/PRIVATE/SLAVE/UNBINDABLE, 无 MS_BIND) */
        if ((a3 & 0x1c0000u) && !(a3 & 0x1000u)) {
            int prop = 0;
            if (a3 & 0x100000u) prop = 1;       /* MS_SHARED */
            else if (a3 & 0x80000u) prop = 2;   /* MS_SLAVE */
            else if (a3 & 0x20000u) prop = 3;   /* MS_UNBINDABLE */
            for (i = 0; i < UK_NMOUNT; i++)
                if (k->mounts[i].used && !strcmp(k->mounts[i].guest, tgt) &&
                    k->mounts[i].ns == p->mnt_ns_id) {
                    k->mounts[i].propagation = prop;
                    return 0;
                }
            return 0; /* 无对应挂载登记时按传播标记接受 (allow-only) */
        }
        for (i = 0; i < UK_NMOUNT; i++) if (!k->mounts[i].used) break;
        if (i == UK_NMOUNT) return -UK_ENOSPC;
        memset(&k->mounts[i], 0, sizeof(uk_mount));
        k->mounts[i].used = 1;
        k->mounts[i].readonly = !!(a3 & 1u);       /* MS_RDONLY */
        k->mounts[i].ns = p->mnt_ns_id;
        k->mounts[i].propagation = (a3 & 0x100000u) ? 1 : 0; /* 默认 private */
        snprintf(k->mounts[i].guest, sizeof(k->mounts[i].guest), "%s", tgt);
        snprintf(k->mounts[i].fstype, 32, "%s", fst[0] ? fst : "bind");
        if (!strcmp(fst, "tmpfs") || !strcmp(fst, "proc") ||
            !strcmp(fst, "sysfs") || !strcmp(fst, "devpts")) {
            k->mounts[i].is_tmpfs = 1;
        } else if (a3 & 0x1000u) {                  /* MS_BIND */
            char sp[UK_PATH_CAP], host[1024];
            /* 解析 src 时临时撤下本槽 (host 尚未填, 否则 uk_host_resolve
             * 命中本空后端挂载项导致 lstat("") ENOENT)。 */
            k->mounts[i].used = 0;
            e = uk_resolve_path(k, (uint32_t)-100, src, sp, sizeof(sp));
            if (e) return e;
            if (uk_host_resolve(k, sp, host, sizeof(host), 1) != 0)
                return -UK_ENOENT;
            k->mounts[i].used = 1;
            snprintf(k->mounts[i].host, sizeof(k->mounts[i].host), "%s", host);
            snprintf(k->mounts[i].fstype, 32, "bind");
        } else return -UK_ENOTSUP;
        uk_channel_arbitrate(UK_CD_DEVICE,
            UK_CH_BIT(UK_CH_HOST_DIRECT) | UK_CH_BIT(UK_CH_VIRTUAL),
            "mount", tgt);
        return 0;
    }
    case 39: { /* umount2(target, flags): 需 CAP_SYS_ADMIN; MNT_DETACH 摘旧根 */
        int i;
        if (!uk_cap_has(p, UK_CAP_SYS_ADMIN)) return -UK_EPERM;
        { int e_ = uk_f_str(k, a0, raw, sizeof(raw)); if (e_) return e_; }
        e = uk_resolve_path(k, (uint32_t)-100, raw, path, sizeof(path));
        if (e) return e;
        for (i = UK_NMOUNT - 1; i >= 0; i--)
            if (k->mounts[i].used && !strcmp(k->mounts[i].guest, path)) {
                k->mounts[i].used = 0;
                return 0;
            }
        /* MNT_DETACH(0x2) 对已 pivot_root 的旧根 ("." / "/") 幂等成功 */
        if ((a1 & 0x2u) && p->pivoted &&
            (!strcmp(path, "/") || !strcmp(path, "."))) return 0;
        return -UK_EINVAL;
    }
    case 41: { /* pivot_root(new_root, put_old): 需 CAP_SYS_ADMIN, 内核语义校验
         * 1) new_root 必须是挂载点且为目录;
         * 2) new_root 不能与当前根同一 mount (须已 establish 新根挂载);
         * 3) put_old 必须在 new_root 之下 (或 "." 同 mount 特例);
         * 4) new_root 父挂载不能是 MS_SHARED (传播会逃逸 namespace);
         * 成功后 p->root_prefix 重根到 new_root, cwd="/", p->pivoted=1。 */
        char joined[1024], oldr[UK_PATH_CAP], nr[UK_PATH_CAP];
        int mi = -1, pi, parent_shared = 0;
        if (!uk_cap_has(p, UK_CAP_SYS_ADMIN)) return -UK_EPERM;
        { int e_ = uk_f_str(k, a0, raw, sizeof(raw)); if (e_) return e_; }
        e = uk_resolve_path(k, (uint32_t)-100, raw, nr, sizeof(nr));
        if (e) return e;
        if (!uk_is_dir_guest(k, nr)) return -UK_ENOENT;
        { int e_ = uk_f_str(k, a1, raw, sizeof(raw)); if (e_) return e_; }
        e = uk_resolve_path(k, (uint32_t)-100, raw, oldr, sizeof(oldr));
        if (e) return e;
        /* new_root 必须是挂载点 (k->mounts 命中 guest==nr, 或 "."/cwd=="/"
         * 自 pivot 特例 —— 对应新 ns 的根挂载即 rootfs_host 本身);
         * 否则 -EINVAL (同真内核)。 */
        for (pi = 0; pi < UK_NMOUNT; pi++)
            if (k->mounts[pi].used && k->mounts[pi].ns == p->mnt_ns_id &&
                !strcmp(k->mounts[pi].guest, nr)) { mi = pi; break; }
        if (mi < 0 && !strcmp(nr, ".") && !strcmp(k->cwd, "/")) mi = 0;
        if (mi < 0) return -UK_EINVAL;
        /* put_old 必须在 new_root 之下 (含自 pivot "." 相等特例) */
        if (strcmp(nr, oldr) && !uk_under_base(nr, oldr) &&
            !(strcmp(nr, ".") && !strcmp(oldr, "."))) return -UK_EINVAL;
        /* 父挂载传播检查: 任何比 nr 短的挂载若 MS_SHARED 则拒绝 */
        for (pi = 0; pi < UK_NMOUNT; pi++) {
            size_t nl = strlen(nr), ml;
            if (!k->mounts[pi].used || pi == mi ||
                k->mounts[pi].ns != p->mnt_ns_id ||
                k->mounts[pi].propagation != 1) continue;
            ml = strlen(k->mounts[pi].guest);
            if (ml < nl && uk_under_base(k->mounts[pi].guest, nr))
                parent_shared = 1;
        }
        if (parent_shared) return -UK_EINVAL;
        /* 重根: 若 new_root 挂载带独立 host 后端, 切 rootfs_host 到该树并
         * root_prefix="/"; 否则自 pivot (new_root="."=当前根), rootfs_host
         * 与 root_prefix 不变。两种情况 guest "/" 都落在 Ubuntu 24.04 树根,
         * PT_INTERP 按 fs->root 解析自动落到 /lib/ld-linux-aarch64.so.1。
         * 旧根挂在 put_old 下, 待 umount2(".", MNT_DETACH) 摘除。 */
        if (mi > 0 && k->mounts[mi].host[0])
            snprintf(k->rootfs_host, sizeof(k->rootfs_host), "%s",
                     k->mounts[mi].host);
        joined[0] = 0; (void)joined;
        p->pivoted = 1;
        snprintf(k->cwd, sizeof(k->cwd), "/");
        uk_proc_save_fds(k);
        uk_channel_arbitrate(UK_CD_DEVICE,
            UK_CH_BIT(UK_CH_HOST_DIRECT) | UK_CH_BIT(UK_CH_VIRTUAL),
            "pivot_root", nr);
        snprintf(k->audit, sizeof(k->audit),
                 "rootfs_boot: pivot_root new_root=%s put_old=%s ns=%u "
                 "host_root=%s pivoted=1", nr, oldr, p->mnt_ns_id,
                 k->rootfs_host);
        return 0;
    }
    case 78: { /* readlinkat(dirfd, path, buf, bufsiz) */
        char host[1024], tgt[UK_PATH_CAP]; ssize_t tn; uint32_t n;
        { int e_ = uk_f_str(k, a1, raw, sizeof(raw)); if (e_) return e_; }
        e = uk_resolve_path(k, a0, raw, path, sizeof(path)); if (e) return e;
        if (!strcmp(path, "/proc/self/exe") ||
            (!strncmp(path, "/proc/", 6) && !strcmp(path + strlen(path) - 4, "/exe"))) {
            snprintf(tgt, sizeof(tgt), "%s", p->exe[0] ? p->exe : "/bin/uksh");
            tn = (ssize_t)strlen(tgt);
        } else if (!strcmp(path, "/proc/self")) {
            tn = snprintf(tgt, sizeof(tgt), "%u", p->guest_pid);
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
            } else if (fi < 0 && uk_persist_whiteouted(k, path)) {
                return -UK_ENOENT;
            } else {
                if (uk_host_resolve(k, path, host, sizeof(host), 0) != 0)
                    return -UK_ENOENT;
                tn = readlink(host, tgt, sizeof(tgt) - 1);
                if (tn < 0) return -UK_EINVAL;
                tgt[tn] = 0;
            }
        }
        n = (uint32_t)tn; if (n > a3) n = a3;
        return vm_write(k, a2, (const uint8_t *)tgt, n) ? -UK_EFAULT
                                                         : (int32_t)n;
    }
    case 129: case 130: case 131: { /* kill/tkill/tgkill */
        int32_t target; int sig; int i, found = 0;
        if (nr == 129) { target = (int32_t)a0; sig = (int)a1; }
        else if (nr == 130) { target = (int32_t)a0; sig = (int)a1; }
        else { target = (int32_t)a1; sig = (int)a2; }
        if (sig < 0 || sig > 64) return -UK_EINVAL;
        if (nr != 129) {                    /* tid 目标 = 所属进程 */
            int gi = uk_gthr_find(k, (uint32_t)target);
            if (gi < 0) return -3; /* ESRCH (BA3) */
            target = (int32_t)k->gthr[gi].pid;
        }
        if (target > 0) {
            uk_proc *q = uk_proc_find(k, (uint32_t)target);
            if (!q || q->state == 3) return -3; /* ESRCH */
            if (sig) uk_sig_send(k, q, sig);
            return 0;
        }
        for (i = 0; i < UK_NPROC; i++) {
            uk_proc *q = &k->procs[i];
            if (!q->used || q->state == 3) continue;
            if (target == 0 && q->pgid != p->pgid) continue;
            if (target < -1 && (int32_t)q->pgid != -target) continue;
            found = 1;
            if (sig) uk_sig_send(k, q, sig);
        }
        return found ? 0 : -3;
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
    case 135: { /* rt_sigprocmask(how, set, oset, sigsetsize) */
        uint64_t old = p->blocked, set = 0;
        if (a3 != 8) return -UK_EINVAL;
        if (a2) {
            uint8_t v[8]; uk_put64(v, 0, old);
            if (vm_write(k, a2, v, 8)) return -UK_EFAULT;
        }
        if (a1) {
            if (uk_mem_check(k, a1, 8, 1)) return -UK_EFAULT;
            memcpy(&set, k->mem + a1, 8);
            set &= ~((1ull << 8) | (1ull << 18)); /* KILL/STOP 不可阻塞 */
            if (a0 == 0) p->blocked |= set;        /* SIG_BLOCK */
            else if (a0 == 1) p->blocked &= ~set;  /* SIG_UNBLOCK */
            else if (a0 == 2) p->blocked = set;    /* SIG_SETMASK */
            else return -UK_EINVAL;
        }
        return 0;
    }
    case 136: { /* rt_sigpending(set, sigsetsize) */
        uint8_t v[8];
        if (a1 != 8) return -UK_EINVAL;
        uk_put64(v, 0, p->pending & p->blocked);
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
        p->blocked = mask;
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
    case 154: { /* setpgid(pid, pgid): 参数按 PID ns 视图映射回内核 pid */
        uk_proc *q = a0 ? uk_proc_find(k, uk_guest_to_pid(k, a0)) : p;
        uint32_t pg = a1 ? uk_guest_to_pid(k, a1) : (q ? q->pid : 0);
        if (!q || q->state == 3) return -3;
        if (q != p && q->ppid != p->pid) return -UK_EACCES;
        if (q->sid == q->pid && q != p) return -UK_EACCES;
        if (pg != q->pid && !uk_proc_find(k, pg)) {
            int i, found = 0;
            for (i = 0; i < UK_NPROC; i++)
                if (k->procs[i].used && k->procs[i].pgid == pg &&
                    k->procs[i].sid == q->sid) found = 1;
            if (!found) return -UK_EINVAL;
        }
        q->pgid = pg;
        return 0;
    }
    case 155: { /* getpgid(pid): 返回 guest PID ns 视图的进程组 */
        uk_proc *q = a0 ? uk_proc_find(k, uk_guest_to_pid(k, a0)) : p;
        return q ? (int32_t)uk_pid_to_guest(k, q->pgid) : -3;
    }
    case 156: { /* getsid(pid): 返回 guest PID ns 视图的会话 */
        uk_proc *q = a0 ? uk_proc_find(k, uk_guest_to_pid(k, a0)) : p;
        return q ? (int32_t)uk_pid_to_guest(k, q->sid) : -3;
    }
    case 157: { /* setsid: 返回 guest PID ns 视图的会话首领 PID */
        /* AZ2: guest 初进程已是会话首领 (sid=pgid=pid), 首次
         * setsid 幂等成功并以 ctty=-2 标记, 重复调用 -EPERM。 */
        if (p->pgid == p->pid && p->sid == p->pid && p->ctty == -2)
            return -UK_EPERM;
        p->sid = p->pid; p->pgid = p->pid; p->ctty = -2;
        return (int32_t)uk_pid_to_guest(k, p->pid);
    }
    case 260: { /* wait4(pid, status, options, rusage) */
        int i, have_child = 0;
        if (a2 & ~0xbu) return -UK_EINVAL;
        for (i = 0; i < UK_NPROC; i++) {
            uk_proc *c = &k->procs[i];
            int st = -1;
            if (!c->used || c->ppid != p->pid) continue;
            if ((int32_t)a0 > 0 && (int32_t)c->pid != (int32_t)a0) continue;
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
                return (int32_t)c->pid;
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
        e = uk_resolve_path(k, nr == 221 ? (uint32_t)-100 : a0,
                            raw, path, sizeof(path));
        if (e) return e;
        { static const char *xp[] = { "execute" };
          int he = uk_hook_named_path(k, uk_label_for_path(k->pol, path),
                                 path, "file", xp, 1, "execve");
          if (he) return he; }
        { /* phase21: exec 真切换 guest 域, 嵌套运行返回回落登记 */
          uint32_t gsaved = uk_guest_exec_transition(k, path);
          int32_t er = uk_execve_sys(k, path, argv_addr, envp_addr);
          uk_guest_exec_restore(k, gsaved);
          return er; }
    }
    case 146: case 144: { /* setuid/setgid */
        if (p->euid != 0 && a0 != p->uid && a0 != p->euid)
            return -UK_EPERM;
        if (nr == 146) { p->uid = p->euid = a0; k->uid = a0; uk_cap_sync_euid(p); }
        else { p->gid = p->egid = a0; k->gid = a0; }
        return 0;
    }
    case 145: case 143: { /* setreuid/setregid (简化) */
        if (nr == 145) {
            if ((int32_t)a0 >= 0) p->uid = a0;
            if ((int32_t)a1 >= 0) { p->euid = a1; k->uid = a1; uk_cap_sync_euid(p); }
        } else {
            if ((int32_t)a0 >= 0) p->gid = a0;
            if ((int32_t)a1 >= 0) { p->egid = a1; k->gid = a1; }
        }
        return 0;
    }
    case 147: case 149: { /* setresuid/setresgid */
        if (nr == 147) {
            if ((int32_t)a0 >= 0) p->uid = a0;
            if ((int32_t)a1 >= 0) { p->euid = a1; k->uid = a1; uk_cap_sync_euid(p); }
        } else {
            if ((int32_t)a0 >= 0) p->gid = a0;
            if ((int32_t)a1 >= 0) { p->egid = a1; k->gid = a1; }
        }
        return 0;
    }
    case 148: case 150: { /* getresuid/getresgid */
        uint8_t v[4];
        uk_put32(v, 0, nr == 148 ? p->uid : p->gid);
        if (vm_write(k, a0, v, 4)) return -UK_EFAULT;
        uk_put32(v, 0, nr == 148 ? p->euid : p->egid);
        if (vm_write(k, a1, v, 4)) return -UK_EFAULT;
        uk_put32(v, 0, nr == 148 ? p->uid : p->gid);
        if (vm_write(k, a2, v, 4)) return -UK_EFAULT;
        return 0;
    }
    case 158: { /* getgroups(size, list) */
        if (!a0) return 1;
        { uint8_t v[4]; uk_put32(v, 0, p->gid);
          return vm_write(k, a1, v, 4) ? -UK_EFAULT : 1; }
    }
    case 159: return p->euid == 0 ? 0 : -UK_EPERM; /* setgroups */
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
        uk_put64(v, 40, UK_NFILE);
        uk_put64(v, 48, UK_NFILE); uk_put64(v, 56, 0x756b);
        uk_put64(v, 64, 255); uk_put64(v, 72, 4096);
        return vm_write(k, nr == 43 ? a1 : a1, v, sizeof(v))
               ? -UK_EFAULT : 0;
    }
    case 36: { /* symlinkat(target, dirfd, linkpath): memfs 链接文件 */
        char tgt[UK_PATH_CAP], mpath[UK_PATH_CAP]; int32_t fi;
        { int e_ = uk_f_str(k, a0, tgt, sizeof(tgt)); if (e_) return e_; }
        { int e_ = uk_f_str(k, a2, raw, sizeof(raw)); if (e_) return e_; }
        e = uk_resolve_path(k, a1, raw, path, sizeof(path)); if (e) return e;
        if (uk_parent_missing(k, path)) return -UK_ENOENT;
        uk_memfs_path(k, path, mpath, sizeof(mpath));
        if (uk_file_find(k, mpath) >= 0) return -UK_EEXIST;
        if (!uk_persist_whiteouted(k, path) &&
            uk_persist_lower_exists(k, mpath)) return -UK_EEXIST;
        fi = uk_file_new(k, mpath, uk_label_for_path(k->pol, path));
        if (fi < 0) return -UK_ENOSPC;
        k->files[fi].mode = 0120777u;
        snprintf((char *)k->files[fi].data, UK_FILESZ, "%s", tgt);
        k->files[fi].len = (uint32_t)strlen(tgt);
        (void)uk_persist_sync_idx(k, fi);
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
        fi = uk_file_find(k, mo);
        if (fi < 0) fi = uk_overlay_copyup(k, oldp, mo); /* 下层先 copy-up */
        if (fi < 0) return -UK_ENOENT;
        if (uk_parent_missing(k, newp)) return -UK_ENOENT;
        if (nr == 37 && (k->files[fi].mode & 0170000u) == 0040000u)
            return -UK_EPERM;  /* link 目录 */
        if (nr == 38) {
            int32_t ex = uk_file_find(k, mn);
            int src_dir = (k->files[fi].mode & 0170000u) == 0040000u;
            int dst_dir = uk_is_dir_guest(k, newp);
            if (!src_dir && dst_dir) return -UK_EISDIR;
            if (src_dir && ex >= 0 && !dst_dir) return -UK_ENOTDIR;
            if (ex >= 0 && ex != fi) k->files[ex].used = 0;
            snprintf(k->files[fi].path, sizeof(k->files[fi].path), "%s", mn);
            uk_persist_rename(k, mo, mn); /* 宿主 rename 原子迁移 */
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
          (void)uk_persist_sync_idx(k, nf);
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
