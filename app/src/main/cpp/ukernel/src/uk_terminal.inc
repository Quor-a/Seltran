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
    /* rootfs-boot phase8: boot 会话 PID1 时 fg/session 同 ns 视图 */
    t->fg_pgrp = k->procs[0].ns_pid ? (int)k->procs[0].ns_pid : 1000;
    t->session = t->fg_pgrp;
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
        (char *)"PAGER=cat", /* P0 doctor dpkg -l pager */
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
    k->procs[0].uid = k->procs[0].euid = k->procs[0].suid = 0;
    k->procs[0].gid = k->procs[0].egid = k->procs[0].sgid = 0;
    k->procs[0].ngroups = 0;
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
        /* 发行版 rootfs (如 Ubuntu 24.04) 无 uksh —— ukernel 自带
         * shell 名; 自动回退到该 rootfs 的 /bin/sh (dash), 使
         * --terminal --rootfs <distro> 直接可用。 */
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
    { char ex[UK_PATH_CAP];
      snprintf(ex, sizeof(ex), "%s", shell_guest);
      if (uk_expand_links(k, ex, sizeof(ex), 1, 0, "/", NULL) == 0)
          snprintf(k->procs[0].exe, sizeof(k->procs[0].exe), "%s", ex);
      else
          snprintf(k->procs[0].exe, sizeof(k->procs[0].exe), "%s",
                   shell_guest); }
    uk_proc_set_cmdline(k, &k->procs[0], gargv);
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
      memset(&cf, 0, sizeof(cf)); uk_chip_apply_conf_k(&cf, k);
      cf.mem = k->mem; cf.memsz = UK_MEM; cf.memsz_ptr = &uk_mem_sz; cf.memsz_cap = UK_MEM_MAX; cf.entry = entry;
      cf.sp_init = sp; cf.reg = k->procs[0].reg; cf.svc = a64_svc;
      cf.opaque = k; cf.maxsteps = 200000000000ull; /* apt phase2: py_compile 276 文件超 2e9 步撞限静默 127, 长驻进程放宽 100x */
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
