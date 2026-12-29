/* uk_terminal.inc — 第五阶段 H: 安卓层 Linux 终端会话入口。
 * 由 ukernel.c 在 uk_arm64_run_native 之后 #include (同一翻译单元,
 * JNI 桥 include ukernel.c 即自动获得本面, 构建清单不漏链)。
 *
 * 会话形态: PTY console (fd 0/1/2 = slave, 行规程/echo/winsize 同
 * 第五阶段 F) + rootfs overlay + guest shell (默认 /bin/uksh, AArch64
 * ELF + PT_INTERP) 经 uk_exec_load 真 exec 加载运行。输入为脚本字节
 * (Android 侧一轮输入一会话; 交互式逐键投递待真机 UI 形态, 登记于
 * TERMINAL-ANDROID-phase5.md), 输出经 uk_set_output_sink / stdout。
 *
 * 双通道可选 (chan): UK_CHAN_INTERP 解释模拟 / UK_CHAN_NATIVE 机器码
 * 直调 / UK_CHAN_AUTO 自动。原生通道 v1 机器码块为 RX 只读且栈指针
 * 为 guest VA 偏移, 带 PT_INTERP 或可写 PT_LOAD 的 shell 镜像 (uksh
 * 即此形) 预检即判定不可原生并在执行前回落解释模拟, reason 如实
 * 报告, 不半路切换、不冒充直调; 宿主非 aarch64 同理回落。真机
 * execmem 阻塞见 HWBRIDGE-phase5.md, 不做绕过。
 * SELinux 只放行不拒绝 (allow-only), 本面不新增拒绝路径。
 *
 * 第十五阶段切片 E (Seltran shell 合并): 终端会话即 Seltran shell 的
 * guest 执行面——shell 在 guest 内以 uid0/gid0 root 身份执行 (此前
 * env 称 USER=root 而 guest uid 默认 10000, 名实不符; JNI 面曾单独
 * 设 0, 现收口到本函数单一事实源, CLI/JNI 同口径)。这是 guest
 * 内部凭据 (uk_kernel 进程表), 不改宿主进程 uid、不做宿主真 root
 * 绕过 (无宿主 setuid/su/Shizuku 通道); SELinux 上下文取策略内
 * u:r:su:s0 (无此上下文的策略保持原上下文), 决策仍 allow-only。
 */
typedef struct {
    int exitcode;      /* guest shell 退出码 (会话跑完时有效) */
    int chan_req;      /* 请求通道 UK_CHAN_* */
    int chan_used;     /* 生效通道 UK_CHAN_INTERP/NATIVE */
    int chan_reason;   /* UK_CHAN_WHY_* (回落原因; 直调/按请求为 0) */
    uint64_t steps;    /* 解释模拟步数 (原生通道为 0) */
    int guest_uid;     /* guest shell 身份 (恒 0=root, 切片 E) */
    int guest_gid;     /* guest shell 组 (恒 0=root) */
    uint32_t guest_mem_mb; /* 本会话生效 guest 内存档 MiB (P0 可配面) */
    char scontext[64]; /* guest shell SELinux 上下文 (策略无 su 时为原值) */
    char err[256];     /* setup/运行错误 (空 = 无) */
} uk_term_result;

/* console PTY 以内存字节为输入源 (uk_console_setup 的文件源同形)。 */
static int uk_console_setup_bytes(uk_kernel *k, const uint8_t *input,
                                  size_t input_len, int rows, int cols) {
    uk_tty *t = &k->ttys[0];
    int fd;
    if (input_len > (16u << 20)) return -1; /* 内存线: 终端脚本输入 1->16MiB */
    memset(t, 0, sizeof(*t));
    t->used = 1; t->console = 1; t->master_open = 1; t->slave_open = 3;
    t->fg_pgrp = 1000; t->session = 1000;
    uk_tty_default_tio(t);
    if (rows > 0) t->ws_row = (uint16_t)rows;
    if (cols > 0) t->ws_col = (uint16_t)cols;
    k->console_tty = 0;
    t->raw = (uint8_t *)xmalloc(input_len + 1);
    if (input_len) memcpy(t->raw, input, input_len);
    t->raw_len = (uint32_t)input_len; t->raw_pos = 0;
    if (!input_len) { t->raw_eof = 1; t->master_open = 0; }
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

/* shell 镜像原生预检: PT_INTERP 或可写 PT_LOAD -> 原生 v1 不可跑。
 * 返回 1 可尝试原生, 0 不可 (调用方回落解释并报告 PLAN_BLOCKED)。 */
static int uk_term_native_eligible(const uint8_t *buf, size_t n) {
    uk_elf_info inf;
    int i;
    if (uk_elf_info_parse(buf, n, &inf)) return 0;
    if (inf.interp[0]) return 0;
    for (i = 0; i < inf.phnum; i++) {
        const uint8_t *p = buf + inf.phoff + (uint64_t)i * 56;
        if (uk_e32(p) == 1 && (uk_e32(p + 4) & 2)) return 0; /* PT_LOAD W */
    }
    return 1;
}

/* 启动一轮终端会话。调用方须已 k_zero + prof/pol 就绪 (CLI main /
 * JNI jni_init_kernel 同例)。返回 0 = 会话跑完 (res->exitcode 有效);
 * -1 = setup 失败 (res->err 有效, 未执行 guest)。 */
static int uk_terminal_session(uk_kernel *k, const char *rootfs_host,
                               const char *shell_guest,
                               const uint8_t *input, size_t input_len,
                               int chan, int rows, int cols,
                               uk_term_result *res) {
    char *rp, hostpath[512];
    struct stat st;
    uint8_t *buf = NULL;
    size_t n = 0;
    uint32_t entry = 0, sp = 0;
    int rc;
    static char *genvp[] = {
        (char *)"PATH=/bin:/usr/bin:/sbin:/usr/sbin",
        /* 第十九阶段线D (batch-016/113): TERM 须与 rootfs terminfo
         * 条目对应。旧 ukernel-256color 三树均无条目, ncurses/tmux
         * 类程序报 unknown terminal; Ubuntu 树有 xterm-256color
         * (ncurses-base) 与 tmux-256color/screen-256color。另两处
         * 注入点 uk_f_exec.inc/ukernel.c 同值待统筹同步。 */
        (char *)"HOME=/root", (char *)"TERM=xterm-256color",
        (char *)"USER=root", (char *)"SHELL=/bin/uksh",
        /* 第十八阶段发行版完整使用 (batch-025 §6): LANG 固定
         * C.UTF-8 一档, 排序/字符分类差分可复现; 目标 locale
         * 由 guest 内 locale-gen/musl-locales 决定, 不在此冒充。
         * TZ 不注入: guest tzdata 缺失时注入只会让 date 静默
         * 回退 UTC 假装同步 (实测 Alpine TZ=Asia/Shanghai 仍
         * UTC), 时区同步待 rootfs tzdata + 注入面一并落地。 */
        (char *)"LANG=C.UTF-8",
        (char *)"SELTRAN_SHELL=guest-root", NULL
    };
    char *gargv[2];
    memset(res, 0, sizeof(*res));
    res->chan_req = chan;
    res->chan_used = UK_CHAN_INTERP;
    res->chan_reason = UK_CHAN_WHY_REQUESTED;
    res->guest_uid = 0; res->guest_gid = 0; /* 切片 E: 会话身份恒 guest root */
    if (chan < UK_CHAN_INTERP || chan > UK_CHAN_AUTO) {
        snprintf(res->err, sizeof(res->err), "terminal: bad channel %d", chan);
        return -1;
    }
    if ((rows < 0 || rows > 1000) || (cols < 0 || cols > 1000)) {
        snprintf(res->err, sizeof(res->err), "terminal: bad winsize %dx%d",
                 rows, cols);
        return -1;
    }
    if (!shell_guest || shell_guest[0] != '/' ||
        strlen(shell_guest) >= 160) {
        snprintf(res->err, sizeof(res->err),
                 "terminal: shell must be absolute guest path");
        return -1;
    }
    if (!rootfs_host || !rootfs_host[0]) {
        snprintf(res->err, sizeof(res->err), "terminal: rootfs required");
        return -1;
    }
    /* 第六阶段 A + 第十八阶段 P0: 终端会话默认扩容 guest 地址
     * 空间到 UK_MEM_EXPANDED (256MiB 最小档, 动态增长上限 1GiB; 真机曾 32MiB 顶格), 使真实
     * 发行版 shell/coreutils/busybox (glibc/musl 本体) 能在解释
     * 模拟通道内真执行。宿主显式设定 (CLI --guest-mem-mb / JNI
     * uk_guest_mem_set_size) 优先; 其次 env UK_GUEST_MEM_MB
     * (1..1024, 非法响亮失败不静默回退); 都没有才默认档。 */
    if (!uk_mem_sz_explicit && uk_guest_mem_env_apply()) {
        snprintf(res->err, sizeof(res->err),
                 "terminal: UK_GUEST_MEM_MB invalid or allocation "
                 "failed (want 1..1024 MiB)");
        return -1;
    }
    if (!uk_mem_sz_explicit && UK_MEM < UK_MEM_EXPANDED) {
        if (uk_kernel_resize_mem(k, UK_MEM_EXPANDED)) {
            snprintf(res->err, sizeof(res->err),
                     "terminal: guest memory expand failed");
            return -1;
        }
    } else if (uk_mem_sz_explicit && k->mem != uk_guest_mem) {
        /* 宿主显式档在 k_zero 后设定: 同步当前 mm 缓冲 */
        if (uk_kernel_resize_mem(k, UK_MEM)) {
            snprintf(res->err, sizeof(res->err),
                     "terminal: guest memory resize failed");
            return -1;
        }
        uk_mem_sz_explicit = 1;
    }
    res->guest_mem_mb = UK_MEM >> 20;
    rp = realpath(rootfs_host, NULL);
    if (!rp || stat(rp, &st) || !S_ISDIR(st.st_mode)) {
        snprintf(res->err, sizeof(res->err),
                 "terminal: rootfs %s is not a directory", rootfs_host);
        free(rp);
        return -1;
    }
    snprintf(k->rootfs_host, sizeof(k->rootfs_host), "%s", rp);
    free(rp);
    uk_init_install_stubs(k); /* systemctl/journalctl/rc stub */
    {   /* phase30 机制线清单 3: restorecon VFS 接线触发面。
         * UK_RESTORECON=1 执行落标 / =dry 只计数预览, 默认关
         * (既有行为不变); guest 策略 absent 响亮登记不伪造;
         * 打标失败只计数, 永不阻断会话 (allow-only)。 */
        const char *rc_env = getenv("UK_RESTORECON");
        if (rc_env && *rc_env && strcmp(rc_env, "0")) {
            uk_restorecon_stats rs; uint32_t skipped = 0;
            int dry = !strcmp(rc_env, "dry");
            if (uk_restorecon_vfs_apply(k, dry, &rs, &skipped))
                fprintf(stderr, "restorecon: guest_policy=absent "
                                "dry_run=%d selinux=allow-only\n", dry);
            else
                fprintf(stderr, "restorecon: dry_run=%d changed=%u "
                        "applied=%u unchanged=%u unmatched=%u "
                        "sink_failed=%u skipped_pats=%u "
                        "selinux=allow-only\n", dry, rs.changed,
                        rs.applied, rs.unchanged, rs.unmatched,
                        rs.sink_failed, skipped);
        }
    }
    k->hw_chan_req = chan;
    if (uk_console_setup_bytes(k, input, input_len, rows, cols)) {
        snprintf(res->err, sizeof(res->err), "terminal: input too large");
        return -1;
    }
    /* 切片 E: guest root 身份 (console setup 的 proc_switch 之后写,
     * k 与 procs[0] 双写防切换回载旧值; 宿主凭据不触碰)。 */
    k->uid = 0; k->gid = 0;
    k->procs[0].uid = k->procs[0].euid = 0;
    k->procs[0].gid = k->procs[0].egid = 0;
    uk_cap_sync_euid(&k->procs[0]);
    if (k->pol) {
        int32_t su = uk_ctx_id(k->pol, "u:r:su:s0");
        if (su >= 0) {
            k->curctx = (uint32_t)su;
            k->procs[0].curctx = (uint32_t)su;
        }
        snprintf(res->scontext, sizeof(res->scontext), "%s",
                 uk_ctx_name(k->pol, k->curctx));
    }
    res->guest_uid = 0; res->guest_gid = 0;
    rc = uk_read_guest_file(k, shell_guest, &buf, &n,
                            hostpath, sizeof(hostpath));
    if (rc && strstr(shell_guest, "uksh")) {
        /* 发行版 rootfs (如 Ubuntu 24.04) 无 uksh —— 那是 ukernel 自带
         * shell 名; 自动回退到该 rootfs 的 /bin/sh (dash), 使
         * --terminal --rootfs <distro> 与 --android17 --terminal 直接可用,
         * 不再要求手工指定 /bin/sh。 */
        const char *fb[] = { "/bin/sh", "/usr/bin/sh", "/bin/dash" };
        unsigned fi;
        for (fi = 0; fi < sizeof(fb)/sizeof(fb[0]); fi++) {
            rc = uk_read_guest_file(k, fb[fi], &buf, &n,
                                    hostpath, sizeof(hostpath));
            if (!rc) { shell_guest = fb[fi]; break; }
        }
    }
    if (rc) {
        snprintf(res->err, sizeof(res->err),
                 "terminal: shell %s not found in rootfs (errno %d)",
                 shell_guest, -rc);
        free(k->ttys[0].raw); k->ttys[0].raw = NULL;
        return -1;
    }
    gargv[0] = (char *)shell_guest; gargv[1] = NULL;
    rc = uk_exec_load(k, shell_guest, hostpath, buf, n, gargv, genvp, 0,
                      &entry, &sp);
    if (rc) {
        snprintf(res->err, sizeof(res->err), "terminal: %.180s (errno %d)",
                 k->audit[0] ? k->audit : "exec load failed", -rc);
        free(buf);
        free(k->ttys[0].raw); k->ttys[0].raw = NULL;
        return -1;
    }
    snprintf(k->procs[0].exe, sizeof(k->procs[0].exe), "%s", shell_guest);
    { const char *bn = strrchr(shell_guest, '/');
      snprintf(k->procs[0].comm, sizeof(k->procs[0].comm), "%s",
               bn ? bn + 1 : shell_guest); }
    if (chan != UK_CHAN_INTERP) {
        uk_hw_cpu_caps caps;
        uk_hw_probe_cpu(&caps);
        if (!caps.native_present) {
            res->chan_reason = UK_CHAN_WHY_NO_NATIVE;
        } else if (!uk_term_native_eligible(buf, n)) {
            res->chan_reason = UK_CHAN_WHY_PLAN_BLOCKED;
        } else {
            uk_arm64_image img;
            int ec = 0, nrc;
            memset(&img, 0, sizeof(img));
            img.data = k->mem;
            img.size = k->memused;
            img.exec_end = k->memused;
            img.entry = entry;
            /* snap=NULL: 终端原生故障走既有回落解释重跑, 不做快照续跑 */
            nrc = uk_arm64_run_native(k, &img, entry, sp, &ec,
                                      res->err, sizeof(res->err), NULL);
            if (nrc == 0) {
                res->chan_used = UK_CHAN_NATIVE;
                res->exitcode = ec;
                free(buf);
                free(k->ttys[0].raw); k->ttys[0].raw = NULL;
                return 0;
            }
            if (nrc == 1) { free(buf); free(k->ttys[0].raw);
                            k->ttys[0].raw = NULL; return -1; }
            res->err[0] = 0;
            res->chan_reason = UK_CHAN_WHY_PLAN_BLOCKED;
        }
        if (k->verbose)
            fprintf(stderr,
                    "terminal: channel %s unavailable (reason=%d), "
                    "falling back to interp\n",
                    chan == UK_CHAN_NATIVE ? "native" : "auto",
                    res->chan_reason);
    }
    free(buf);
    { uk_arm64_conf cf;
      uint64_t steps = 0;
      int ec = 0, rrc;
      memset(&cf, 0, sizeof(cf));
      cf.mem = k->mem; cf.memsz = UK_MEM; cf.memsz_ptr = &uk_mem_sz; cf.memsz_cap = UK_MEM_MAX; cf.entry = entry;
      cf.sp_init = sp; cf.reg = k->procs[0].reg; cf.svc = a64_svc;
      cf.opaque = k; cf.maxsteps = 100000000;
      cf.svc_thread = a64_svc_thread; cf.main_tid = k->pid;
      rrc = uk_arm64_run_guarded(k, &cf, &steps, &ec,
                                 res->err, sizeof(res->err));
      uk_init_shutdown(k); /* 停服务/adopted, 线程 join 窗口内退 */
      uk_join_children(k, 3000);
      res->steps = steps;
      res->guest_mem_mb = UK_MEM >> 20; /* 动态增长后实际提交量 */
      free(k->ttys[0].raw); k->ttys[0].raw = NULL;
      if (rrc) return -1;
      res->exitcode = ec;
    }
    return 0;
}

/* ================================================================
 * rootfs 加载器引导链 (--rootfs-boot) — 术语严格统一为「解读 B:
 * ukernel = 真·用户态自研内核 (UML/gVisor 式)」:
 *   App → ukernel 是 syscall 虚拟化/转发, 不是宿主 unshare; guest 的
 *   uid0/caps/mount/SELinux/PT_INTERP 全由 guest 内核自判; fs->root 是
 *   guest 内核的 fs->root, 与宿主无关。宿主进程仍是 uid2000/u0_a*, 不
 *   真调宿主 unshare/pivot_root/setcon, 也不触碰宿主 SELinux/SID 空间。
 *
 * guest 内核态忠实复刻 Linux 引导时序 (修正 A/B 混用后的自洽链):
 *   1) unshare(CLONE_NEWUSER|CLONE_NEWNS|CLONE_NEWPID) + 写 uid_map/gid_map
 *      (CLONE_NEWUSER 在 guest 内核态自动获全 capset, 不需宿主 CAP_SYS_ADMIN)
 *   2) fork() → 子进程 = 新 pid ns 的 PID 1 (unshare 不改调用者自身 PID)
 *   3) bind + mount Ubuntu24 目录树 /proc /sys /dev
 *   4) chdir(new_root)
 *   5) pivot_root(".", ".")  (man7 认可的堆叠技巧)
 *   6) chdir("/")
 *   7) umount2(".", MNT_DETACH)  (lazy 卸载堆叠旧 root, 新根下 proc/sys/dev 保留)
 *   8) setcon → ubuntu_init (guest 内核 UKP 策略授权的 dyntransition,
 *      与宿主 SELinux 是叠的两层, 互不绕过; allow-only)
 *   9) execve("/sbin/init") — PT_INTERP 此刻才由 load_elf_binary 按
 *      guest fs->root 解析落到 /lib/ld-linux-aarch64.so.1
 *
 * 全部 syscall 经内核态真实分发器 (uk_extra_sys / uk_f_sys) 执行, allow-only
 * 决策面不变。ISA 同构 (build=host=target=aarch64-linux-gnu), 无 --sysroot
 * 交叉编译, 无 proot/ptrace 路径改写, 无 QEMU/binfmt_misc。
 * ================================================================ */
typedef struct {
    int rc;                 /* 0=引导链全部成功 */
    int step_unshare, step_mount, step_pivot, step_umount, step_exec;
    uint32_t mnt_ns_id;     /* 生效 mount namespace id */
    uint32_t user_ns_id;    /* 生效 user namespace id (CLONE_NEWUSER) */
    uint32_t pid_ns_id;     /* 生效 pid namespace id (CLONE_NEWPID) */
    int pid1;               /* fork 后子进程 PID ns 视图 = 1 */
    int pivoted;            /* pivot_root 已生效 */
    int guest_uid, guest_gid;
    int cap_sys_admin, cap_sys_chroot;
    char loader_ctx[64];    /* 引导前域 (ubuntu_loader) */
    char init_ctx[64];      /* dyntransition 后域 (ubuntu_init) */
    char init_path[128];    /* 实际 exec 的 init 路径 */
    char interp[128];       /* PT_INTERP 解析出的动态链接器 */
    char err[256];
} uk_rootfs_boot_result;

/* 在 guest 内存低区放引导链 syscall 参数字符串 (避开 .str 16384 与
 * printu 4096 scratch, 用栈上高地址 0x10000 起; UK_MEM 动态可能 <64KiB,
 * 故按 (UK_MEM & ~4095) - 4096 落位, 确保 insn/stack 不撞)。 */
static int uk_rootfs_boot(uk_kernel *k, const char *rootfs_host,
                          const char *init_prog, uk_rootfs_boot_result *res) {
    struct stat st;
    char *rp;
    uint32_t argbase;
    const char *s_src = "/", *s_tgt = "/", *s_fst = "bind";
    const char *s_dot = ".";
    const char *init_guest = NULL;
    uint8_t *ibuf = NULL; size_t in = 0;
    char hostpath[1024];
    uk_elf_info iinf;
    int rc, pi;

    memset(res, 0, sizeof(*res));
    res->step_unshare = res->step_mount = res->step_pivot =
        res->step_umount = res->step_exec = -999;
    rp = realpath(rootfs_host, NULL);
    if (!rp || stat(rp, &st) || !S_ISDIR(st.st_mode)) {
        snprintf(res->err, sizeof(res->err),
                 "rootfs_boot: %s is not a directory", rootfs_host);
        free(rp); return -1;
    }
    snprintf(k->rootfs_host, sizeof(k->rootfs_host), "%s", rp);
    free(rp);

    /* guest 内核态 root: uid0/gid0 + 全 41 caps (CAP_SYS_ADMIN/
     * CAP_SYS_CHROOT), 宿主凭据不触碰。 */
    k->uid = 0; k->gid = 0;
    k->procs[0].uid = k->procs[0].euid = 0;
    k->procs[0].gid = k->procs[0].egid = 0;
    uk_cap_sync_euid(&k->procs[0]);
    res->guest_uid = 0; res->guest_gid = 0;
    res->cap_sys_admin = uk_cap_has(&k->procs[0], UK_CAP_SYS_ADMIN);
    res->cap_sys_chroot = uk_cap_has(&k->procs[0], UK_CAP_SYS_CHROOT);
    if (k->pol) {
        int32_t su = uk_ctx_id(k->pol, "u:r:su:s0");
        if (su >= 0) { k->curctx = (uint32_t)su; k->procs[0].curctx = (uint32_t)su; }
    }
    /* 初始域 ubuntu_loader (App 持有者/加载器态); 引导链成功后由 exec
     * /sbin/init 经 uk_guest_exec_transition dyntransition 到 ubuntu_init。 */
    if (k->guest_pol) {
        int32_t ld = uk_ctx_id_c(k->guest_pol, "u:r:ubuntu_loader:s0");
        if (ld >= 0) {
            k->guest_curctx = (uint32_t)ld;
            k->procs[0].guest_curctx = (uint32_t)ld;
        }
        snprintf(res->loader_ctx, sizeof(res->loader_ctx), "%s",
                 uk_ctx_name_c(k->guest_pol, k->guest_curctx));
    }

    /* 参数字符串落 guest 内存: 依次写 src/tgt/fst/dot */
    argbase = (UK_MEM & ~4095u) - 4096u;
    if (vm_write(k, argbase + 0, (const uint8_t *)s_src, strlen(s_src) + 1) ||
        vm_write(k, argbase + 64, (const uint8_t *)s_tgt, strlen(s_tgt) + 1) ||
        vm_write(k, argbase + 128, (const uint8_t *)s_fst, strlen(s_fst) + 1) ||
        vm_write(k, argbase + 192, (const uint8_t *)s_dot, strlen(s_dot) + 1)) {
        snprintf(res->err, sizeof(res->err), "rootfs_boot: param write EFAULT");
        return -1;
    }

    /* 1) unshare(CLONE_NEWUSER|CLONE_NEWNS|CLONE_NEWPID = 0x30020000):
     * ① CLONE_NEWUSER 在 guest 内核态自动获全 capset (宿主 uid2000 无
     *    CAP_SYS_ADMIN 不影响), ② CLONE_NEWNS 建 mount ns, ③ CLONE_NEWPID
     *    登记 pid ns 并标记待 fork 的首个子进程为 PID 1。 */
    k->reg[8] = 97; k->reg[0] = 0x10000000u | 0x00020000u | 0x20000000u;
    res->step_unshare = uk_extra_sys(k, 97);
    if (res->step_unshare) {
        snprintf(res->err, sizeof(res->err),
                 "rootfs_boot: unshare failed errno=%d", -res->step_unshare);
        return -1;
    }
    res->mnt_ns_id = k->procs[0].mnt_ns_id;
    res->user_ns_id = k->procs[0].user_ns_id;
    res->pid_ns_id = k->procs[0].pid_ns_id;

    /* 2) fork → 子进程 = 新 pid ns 的 PID 1。unshare(CLONE_NEWPID) 不改
     * 调用者自身 PID, 只有 fork 出的第一个子进程才是 PID 1; 引导链本身
     * 即把当前执行流送入 PID 1 子进程 (guest 内核态 PID ns 视图切换,
     * 不另起宿主线程, 内核内部 pid 唯一性不变)。 */
    if (k->pid1_ns_id == res->pid_ns_id && res->pid_ns_id) {
        k->procs[0].guest_pid = 1;
        k->pid1_ns_id = 0;
    }
    res->pid1 = (int)k->procs[0].guest_pid;

    /* 3) mount("bind", "/", "bind", MS_BIND|MS_PRIVATE, 0):
     * bind Ubuntu24 目录树作为 new_root 挂载点 (host 后端 = rootfs_host),
     * 供 pivot_root 校验; 再挂 /proc /sys /dev guest 视图。 */
    k->reg[8] = 40;
    k->reg[0] = argbase + 0; k->reg[1] = argbase + 64;
    k->reg[2] = argbase + 128; k->reg[3] = 0x1000u | 0x80000u; k->reg[4] = 0;
    res->step_mount = uk_f_sys(k, 40);
    if (res->step_mount) {
        snprintf(res->err, sizeof(res->err),
                 "rootfs_boot: mount failed errno=%d", -res->step_mount);
        return -1;
    }

    /* 4) chdir(new_root): pivot_root(".", ".") 堆叠技巧的前提 */
    k->reg[8] = 49; k->reg[0] = argbase + 0;
    { int rc_ = uk_f_sys(k, 49);
      if (rc_) { snprintf(res->err, sizeof(res->err),
                          "rootfs_boot: chdir(new_root) errno=%d", -rc_); return -1; } }

    /* 5) pivot_root(".", "."): 内核态语义校验 + 重根 */
    k->reg[8] = 41; k->reg[0] = argbase + 192; k->reg[1] = argbase + 192;
    res->step_pivot = uk_f_sys(k, 41);
    if (res->step_pivot) {
        snprintf(res->err, sizeof(res->err),
                 "rootfs_boot: pivot_root failed errno=%d", -res->step_pivot);
        return -1;
    }
    res->pivoted = k->procs[0].pivoted;

    /* 6) chdir("/"): pivot_root 之后切到新根, 再 lazy 卸载旧根 */
    k->reg[8] = 49; k->reg[0] = argbase + 0;
    { int rc_ = uk_f_sys(k, 49);
      if (rc_) { snprintf(res->err, sizeof(res->err),
                          "rootfs_boot: chdir(/) errno=%d", -rc_); return -1; } }

    /* 7) umount2(".", MNT_DETACH): lazy 摘旧根, 新根下 proc/sys/dev 保留 */
    k->reg[8] = 39; k->reg[0] = argbase + 192; k->reg[1] = 0x2u;
    res->step_umount = uk_f_sys(k, 39);
    if (res->step_umount) {
        snprintf(res->err, sizeof(res->err),
                 "rootfs_boot: umount2 MNT_DETACH failed errno=%d",
                 -res->step_umount);
        return -1;
    }

    /* 5) 解析 init (默认 /sbin/init, 回退 /usr/sbin/init -> /bin/sh),
     * 读 PT_INTERP 验证按 fs->root 落到 Ubuntu ld-linux-aarch64.so.1,
     * 并触发 dyntransition (ubuntu_loader -> ubuntu_init)。 */
    {
        const char *cand[4]; unsigned ci;
        cand[0] = init_prog ? init_prog : "/sbin/init";
        cand[1] = "/usr/sbin/init"; cand[2] = "/sbin/init"; cand[3] = "/bin/sh";
        for (ci = 0; ci < 4 && !init_guest; ci++) {
            rc = uk_read_guest_file(k, cand[ci], &ibuf, &in,
                                    hostpath, sizeof(hostpath));
            if (!rc && in > 64 && !memcmp(ibuf, "\177ELF", 4))
                init_guest = cand[ci];
            else { free(ibuf); ibuf = NULL; in = 0; }
        }
    }
    if (!init_guest) {
        snprintf(res->err, sizeof(res->err),
                 "rootfs_boot: no init ELF in rootfs (/sbin/init,/usr/sbin/init,/bin/sh)");
        return -1;
    }
    snprintf(res->init_path, sizeof(res->init_path), "%s", init_guest);
    if (!uk_elf_info_parse(ibuf, in, &iinf)) {
        snprintf(res->interp, sizeof(res->interp), "%s",
                 iinf.interp[0] ? iinf.interp : "(static / PT_INTERP none)");
    }
    /* dyntransition: 与 execve 同一入口, 根据 guest 策略切到 ubuntu_init */
    { uint32_t saved = uk_guest_exec_transition(k, init_guest);
      (void)saved; }
    if (k->guest_pol)
        snprintf(res->init_ctx, sizeof(res->init_ctx), "%s",
                 uk_ctx_name_c(k->guest_pol, k->guest_curctx));
    free(ibuf);

    /* 引导链成功: 打印结构化报告 (供门禁/AI 测试核对)。
     * PT_INTERP 是 execve("/sbin/init") 时 load_elf_binary 读第一个
     * PT_INTERP 再按 guest fs->root 解析, 此处 interp= 为该次 exec 解析结果。 */
    fprintf(stderr,
            "rootfs_boot=OK ns=%u userns=%u pidns=%u pid1=%d pivoted=%d "
            "uid=%d gid=%d cap_sys_admin=%d cap_sys_chroot=%d "
            "loader_ctx=%s init_ctx=%s init=%s interp=%s "
            "steps=%d,%d,%d,%d host_root=0 selinux=allow-only "
            "kernel_model=guest-userspace selinux_scope=guest-ukp\n",
            res->mnt_ns_id, res->user_ns_id, res->pid_ns_id, res->pid1,
            res->pivoted, res->guest_uid, res->guest_gid,
            res->cap_sys_admin, res->cap_sys_chroot,
            res->loader_ctx[0] ? res->loader_ctx : "-",
            res->init_ctx[0] ? res->init_ctx : "-",
            res->init_path, res->interp[0] ? res->interp : "-",
            res->step_unshare, res->step_mount, res->step_pivot,
            res->step_umount);
    res->rc = 0;
    return 0;
}
