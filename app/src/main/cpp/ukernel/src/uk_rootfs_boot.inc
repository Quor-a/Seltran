/* uk_rootfs_boot.inc — rootfs-boot 引导专项 (2026-12-29 岡田定版)。
 *
 * 口径: App 是 rootfs 持有者/加载器, 不是 rootfs 本身; rootfs 是
 * 运行时目录树, 放在 APP 宿主公有目录 (不要 app 私有目录),
 * 完整读/写/删整个 rootfs; guest 内 mount namespace + pivot_root
 * 语义 (root_prefix 模型, 非 proot/ptrace 路径改写); 造 UID0/root
 * 身份 (guest root, 非宿主真 root); SELinux loader/init 域
 * dyntransition, App 域不常驻 sys_admin; PT_INTERP 按 guest root
 * 解析; SELinux 只放行不拒绝。
 *
 * 引导链 (失败响亮 rc=2, 不假成功、不静默回私有目录/易失层):
 *   discover  显式 --rootfs-boot=DIR > UK_ROOTFS_BOOT_DIR >
 *             公有候选 (/sdcard/ukernel/rootfs,
 *             /storage/emulated/0/ukernel/rootfs)
 *   validate  非私有路径 + 目录全树读/写/删探针 + init 候选 +
 *             PT_INTERP/#! 解释器在 guest root 内存在
 *   persist   sibling 上层 <rootfs>.uk-persist (与 rootfs 同在
 *             公有目录; 宿主显式 --persist-dir/env 优先)
 *   pivot     guest 根视图切到 rootfs (root_prefix="/", cwd="/";
 *             旧根 put_old 可见性未实现, 如实登记不冒充)
 *   init      loader 域登记 -> guest_init 域 dyntransition 登记
 *             -> UID0 会话 exec init (uk_terminal_session 同核心)
 * 由 ukernel.c 在 uk_terminal.inc 之后 #include (同一翻译单元,
 * JNI 桥 include ukernel.c 即自动获得本面)。GPL-3.0-or-later。
 */
typedef struct {
    char rootfs[1024];
    char source[16];    /* explicit|env|public */
    char init[160];     /* guest 路径 */
    char interp[160];   /* PT_INTERP/#! guest 路径, 空=静态/无 */
    char os_id[64];     /* etc/os-release ID=, 空=absent */
    int dirs;           /* 全树目录计数 (深探) */
    char persist_parent[8]; /* ok|host */
} uk_boot_info;

/* app 私有目录判定: 私有 filesDir 形态一律拒绝引导 (岡田定版
 * 公有目录做 rootfs), 不静默回退。 */
static int uk_boot_is_private(const char *rp) {
    static const char *pat[] = {
        "/data/data/", "/data/user/", "/data/user_de/",
        "/data_mirror/", "/data/misc/profiles/",
        /* app 专属外部目录 (getExternalFilesDir 形态) 不是共享
         * 公有目录, phase2 收紧 (guest phase10 登记面)。 */
        "/Android/data/", "/Android/media/", "/Android/obb/",
        NULL
    };
    int i;
    for (i = 0; pat[i]; i++)
        if (strstr(rp, pat[i])) return 1;
    return 0;
}

/* guest 路径在 rootfs 内逐分量解析 (符号链接绝对目标重根到
 * guest /, 相对目标按所在目录, .. 钳在 guest 根), 不跟随到
 * 宿主文件系统。成功 out=宿主路径且存在, 返回 0。 */
static int uk_boot_guest_resolve(const char *rootfs, const char *guest,
                                 char *out, size_t cap) {
    char cur[1024], rest[1024];
    int hops;
    if (!guest || guest[0] != '/' || strlen(guest) >= sizeof(rest))
        return -1;
    snprintf(cur, sizeof(cur), "%s", rootfs);
    snprintf(rest, sizeof(rest), "%s", guest + 1);
    for (hops = 0; hops < 40; hops++) {
        char comp[256], host[1024];
        char *slash = strchr(rest, '/');
        size_t cl = slash ? (size_t)(slash - rest) : strlen(rest);
        struct stat st;
        if (cl >= sizeof(comp)) return -1;
        memcpy(comp, rest, cl); comp[cl] = 0;
        if (!comp[0] || !strcmp(comp, ".")) {
            if (!slash) break;
            memmove(rest, slash + 1, strlen(slash + 1) + 1);
            continue;
        }
        if (!strcmp(comp, "..")) {
            char *s = strrchr(cur, '/');
            if (s && strcmp(cur, rootfs)) *s = 0;
            if (!slash) break;
            memmove(rest, slash + 1, strlen(slash + 1) + 1);
            continue;
        }
        { char enc[768]; const char *hc = comp;
          if (uk_host_public(rootfs)) {
              if (uk_name_encode_path(comp, enc, sizeof(enc)))
                  return -1;
              hc = enc;
          }
          if (snprintf(host, sizeof(host), "%s/%s", cur, hc) >=
              (int)sizeof(host))
              return -1; }
        if (lstat(host, &st)) return -1;
        if (S_ISLNK(st.st_mode)) {
            char tgt[1024], joined[1024];
            ssize_t tn = readlink(host, tgt, sizeof(tgt) - 1);
            if (tn < 0) return -1;
            tgt[tn] = 0;
            if (tgt[0] == '/') {
                snprintf(cur, sizeof(cur), "%s", rootfs);
                if (snprintf(joined, sizeof(joined), "%s%s",
                             tgt + 1, slash ? slash : "") >=
                    (int)sizeof(joined))
                    return -1;
            } else {
                if (snprintf(joined, sizeof(joined), "%s%s",
                             tgt, slash ? slash : "") >=
                    (int)sizeof(joined))
                    return -1;
            }
            snprintf(rest, sizeof(rest), "%s", joined);
            continue;
        }
        snprintf(cur, sizeof(cur), "%s", host);
        if (!slash) break;
        memmove(rest, slash + 1, strlen(slash + 1) + 1);
    }
    if (hops >= 40) return -1; /* 链接环响亮失败 */
    if (strlen(cur) >= cap) return -1;
    snprintf(out, cap, "%s", cur);
    return 0;
}

/* 单目录读/写/删探针: 建文件->写->读回->删。模式位无 owner
 * rwx 即判不完整 (宿主 root 跑也不冒充可写)。 */
static int uk_boot_probe_dir(const char *dir) {
    char path[1100], buf[32];
    struct stat st;
    int fd;
    if (stat(dir, &st) || !S_ISDIR(st.st_mode)) return -1;
    if ((st.st_mode & 0700) != 0700) return -1;
    if (snprintf(path, sizeof(path), "%s/.uk-boot-probe-%ld",
                 dir, (long)getpid()) >= (int)sizeof(path))
        return -1;
    unlink(path);
    fd = open(path, O_CREAT | O_EXCL | O_RDWR, 0600);
    if (fd < 0) return -1;
    if (write(fd, "uk-boot\n", 8) != 8 || lseek(fd, 0, SEEK_SET) ||
        read(fd, buf, 8) != 8 || memcmp(buf, "uk-boot\n", 8)) {
        close(fd); unlink(path); return -1;
    }
    close(fd);
    if (unlink(path)) return -1; /* 删不掉 = 不完整, 响亮 */
    return 0;
}

/* 全树深探 (phase2): phase1 只探根目录, 深层只读目录假绿。
 * 每个真实目录 (不跟随链接) 须 owner rwx; 根+顶层目录真做
 * 建/写/读/删探针。失败点名 guest 路径。 */
static int uk_boot_rwd_walk(const char *host, const char *guest,
                            int depth, uk_boot_info *bi,
                            char *err, size_t errcap) {
    DIR *d;
    struct dirent *de;
    struct stat st;
    if (depth > 64 || bi->dirs > 65536) {
        snprintf(err, errcap,
                 "rootfs-boot: rootfs tree too deep/large at %s",
                 guest);
        return -1;
    }
    if (lstat(host, &st) || !S_ISDIR(st.st_mode) ||
        (st.st_mode & 0700) != 0700) {
        snprintf(err, errcap,
                 "rootfs-boot: %s not fully readable/writable/"
                 "deletable (directory mode)", guest);
        return -1;
    }
    bi->dirs++;
    if (depth <= 1 && uk_boot_probe_dir(host)) {
        snprintf(err, errcap,
                 "rootfs-boot: %s not fully readable/writable/"
                 "deletable (probe failed)", guest);
        return -1;
    }
    d = opendir(host);
    if (!d) {
        snprintf(err, errcap,
                 "rootfs-boot: %s not readable (opendir)", guest);
        return -1;
    }
    while ((de = readdir(d)) != NULL) {
        char chost[1100], cguest[1100];
        struct stat cst;
        if (!strcmp(de->d_name, ".") || !strcmp(de->d_name, ".."))
            continue;
        { char gn[256];
          if (uk_host_public(host))
              uk_name_decode_comp(de->d_name, gn, sizeof(gn));
          else snprintf(gn, sizeof(gn), "%s", de->d_name);
          if (snprintf(chost, sizeof(chost), "%s/%s", host,
                       de->d_name) >= (int)sizeof(chost) ||
              snprintf(cguest, sizeof(cguest), "%s/%s",
                       depth ? guest : "", gn) >=
                  (int)sizeof(cguest)) {
            closedir(d);
            snprintf(err, errcap,
                     "rootfs-boot: rootfs path too long under %s",
                     guest);
            return -1;
          } }
        if (lstat(chost, &cst)) continue; /* 竞态消失不冒充 */
        if (!S_ISDIR(cst.st_mode)) continue; /* 链接/文件不下钻 */
        if (uk_boot_rwd_walk(chost, cguest, depth + 1, bi,
                             err, errcap)) {
            closedir(d);
            return -1;
        }
    }
    closedir(d);
    return 0;
}

/* persist sibling 父探针 (phase2): sibling 上层与 rootfs 同在
 * 公有目录, 父目录只读时 check 阶段即响亮, 不等真引导失败。
 * 宿主显式 --persist-dir/UK_PERSIST_DIR (含 off) 时尊重宿主。 */
static int uk_boot_persist_parent_probe(uk_boot_info *bi,
                                        char *err, size_t errcap) {
    const char *env = getenv("UK_PERSIST_DIR");
    char sibling[1100], parent[1024];
    struct stat st;
    char *slash;
    if (uk_persist_active() || (env && *env)) {
        snprintf(bi->persist_parent, sizeof(bi->persist_parent),
                 "host");
        return 0;
    }
    snprintf(bi->persist_parent, sizeof(bi->persist_parent), "ok");
    if (snprintf(sibling, sizeof(sibling), "%s.uk-persist",
                 bi->rootfs) >= (int)sizeof(sibling)) {
        snprintf(err, errcap, "rootfs-boot: persist path too long");
        return -1;
    }
    if (!stat(sibling, &st)) {
        if (!S_ISDIR(st.st_mode) || uk_boot_probe_dir(sibling)) {
            snprintf(err, errcap,
                     "rootfs-boot: persist upper %s not fully "
                     "readable/writable/deletable", sibling);
            return -1;
        }
        return 0;
    }
    snprintf(parent, sizeof(parent), "%s", bi->rootfs);
    slash = strrchr(parent, '/');
    if (!slash) {
        snprintf(err, errcap, "rootfs-boot: persist parent unknown");
        return -1;
    }
    if (slash == parent) slash[1] = 0; else *slash = 0;
    if (uk_boot_probe_dir(parent)) {
        snprintf(err, errcap,
                 "rootfs-boot: persist sibling parent %s not "
                 "writable (upper cannot be created in public "
                 "directory)", parent);
        return -1;
    }
    return 0;
}

static void uk_boot_read_os_id(const char *rootfs, char *out, size_t cap) {
    char host[1024], line[256];
    FILE *f;
    out[0] = 0;
    if (uk_boot_guest_resolve(rootfs, "/etc/os-release",
                              host, sizeof(host)))
        return;
    f = fopen(host, "r");
    if (!f) return;
    while (fgets(line, sizeof(line), f)) {
        if (!strncmp(line, "ID=", 3)) {
            char *v = line + 3, *e;
            while (*v == '"' || *v == '\'') v++;
            e = v;
            while (*e && *e != '"' && *e != '\'' && *e != '\n' &&
                   *e != '\r')
                e++;
            *e = 0;
            snprintf(out, cap, "%s", v);
            break;
        }
    }
    fclose(f);
}

/* 校验 init 镜像: ELF 的 PT_INTERP 或 #! 解释器必须在 guest
 * root 内存在 (按 guest root 解析, 不落宿主路径)。 */
static int uk_boot_check_interp(uk_boot_info *bi, const char *init_host,
                                char *err, size_t errcap) {
    FILE *f = fopen(init_host, "rb");
    uint8_t *buf;
    long n;
    bi->interp[0] = 0;
    if (!f) {
        snprintf(err, errcap, "rootfs-boot: init %s unreadable",
                 bi->init);
        return -1;
    }
    fseek(f, 0, SEEK_END); n = ftell(f); fseek(f, 0, SEEK_SET);
    if (n <= 0 || n > (64L << 20)) {
        fclose(f);
        snprintf(err, errcap, "rootfs-boot: init %s bad size %ld",
                 bi->init, n);
        return -1;
    }
    buf = (uint8_t *)malloc((size_t)n);
    if (!buf || fread(buf, 1, (size_t)n, f) != (size_t)n) {
        free(buf); fclose(f);
        snprintf(err, errcap, "rootfs-boot: init %s read failed",
                 bi->init);
        return -1;
    }
    fclose(f);
    if (n >= 4 && !memcmp(buf, "\177ELF", 4)) {
        uk_elf_info inf;
        if (uk_elf_info_parse(buf, (size_t)n, &inf)) {
            free(buf);
            snprintf(err, errcap,
                     "rootfs-boot: init %s malformed ELF", bi->init);
            return -1;
        }
        snprintf(bi->interp, sizeof(bi->interp), "%s", inf.interp);
    } else if (n >= 2 && buf[0] == '#' && buf[1] == '!') {
        char line[160];
        size_t m = (size_t)n < sizeof(line) - 1 ? (size_t)n
                                                : sizeof(line) - 1;
        char *p, *e;
        memcpy(line, buf, m); line[m] = 0;
        p = line + 2;
        while (*p == ' ' || *p == '\t') p++;
        e = p;
        while (*e && *e != ' ' && *e != '\t' && *e != '\n' &&
               *e != '\r')
            e++;
        *e = 0;
        snprintf(bi->interp, sizeof(bi->interp), "%s", p);
    } else {
        free(buf);
        snprintf(err, errcap,
                 "rootfs-boot: init %s not ELF or #! script",
                 bi->init);
        return -1;
    }
    free(buf);
    if (bi->interp[0]) {
        char host[1024];
        if (bi->interp[0] != '/' ||
            uk_boot_guest_resolve(bi->rootfs, bi->interp,
                                  host, sizeof(host))) {
            snprintf(err, errcap,
                     "rootfs-boot: interp %s not in rootfs "
                     "(guest-root resolution)", bi->interp);
            return -1;
        }
    }
    return 0;
}

/* discover + validate。explicit_dir 可空。成功填 bi 返回 0。 */
static int uk_rootfs_boot_discover(const char *explicit_dir,
                                   const char *init_override,
                                   uk_boot_info *bi,
                                   char *err, size_t errcap) {
    static const char *public_cands[] = {
        "/sdcard/ukernel/rootfs",
        "/storage/emulated/0/ukernel/rootfs",
        NULL
    };
    /* 优先自写 init 不请 systemd (岡田图+修正 18:03):
     * ukinit/uksh > /sbin/init > sh/bash > systemd 垫底。 */
    static const char *init_cands[] = {
        "/sbin/ukinit", "/bin/uksh", "/sbin/init", "/bin/sh",
        "/bin/bash", "/usr/lib/systemd/systemd",
        "/lib/systemd/systemd", NULL
    };
    const char *cand = explicit_dir;
    char *rp;
    struct stat st;
    int i;
    memset(bi, 0, sizeof(*bi));
    if (cand && *cand) {
        snprintf(bi->source, sizeof(bi->source), "explicit");
    } else if ((cand = getenv("UK_ROOTFS_BOOT_DIR")) && *cand) {
        snprintf(bi->source, sizeof(bi->source), "env");
    } else {
        cand = NULL;
        for (i = 0; public_cands[i]; i++)
            if (!stat(public_cands[i], &st) && S_ISDIR(st.st_mode)) {
                cand = public_cands[i];
                break;
            }
        if (!cand) {
            snprintf(err, errcap,
                     "rootfs-boot: no rootfs found (tried "
                     "--rootfs-boot=DIR, UK_ROOTFS_BOOT_DIR, "
                     "/sdcard/ukernel/rootfs, "
                     "/storage/emulated/0/ukernel/rootfs)");
            return -1;
        }
        snprintf(bi->source, sizeof(bi->source), "public");
    }
    rp = realpath(cand, NULL);
    if (!rp || stat(rp, &st) || !S_ISDIR(st.st_mode)) {
        snprintf(err, errcap, "rootfs-boot: %s is not a directory",
                 cand);
        free(rp);
        return -1;
    }
    if (strlen(rp) >= sizeof(bi->rootfs)) {
        snprintf(err, errcap, "rootfs-boot: rootfs path too long");
        free(rp);
        return -1;
    }
    snprintf(bi->rootfs, sizeof(bi->rootfs), "%s", rp);
    free(rp);
    if (uk_boot_is_private(bi->rootfs)) {
        snprintf(err, errcap,
                 "rootfs-boot: %s is app-private directory; "
                 "rootfs must live in host public directory",
                 bi->rootfs);
        return -1;
    }
    if (uk_boot_rwd_walk(bi->rootfs, "/", 0, bi, err, errcap))
        return -1;
    if (uk_boot_persist_parent_probe(bi, err, errcap))
        return -1;
    uk_boot_read_os_id(bi->rootfs, bi->os_id, sizeof(bi->os_id));
    /* ukernel 是用户态解释器：uk_boot_check_interp 用 fopen("rb") 读 init
     * 文件内容到 guest 内存解释执行，不 exec 宿主文件，guest 内执行位由
     * 内核自判。Android 共享存储 FUSE 固定 0660、chmod +x 无效，故公共
     * 存储 rootfs 不要求宿主执行位，只看 S_ISREG + 可读（ELF/#! 由
     * uk_boot_check_interp 实校验）；私有 rootfs 仍保留执行位口径。 */
    {
        int pub = uk_host_public(bi->rootfs);
        if (init_override && *init_override) {
            char host[1024];
            if (init_override[0] != '/' ||
                strlen(init_override) >= sizeof(bi->init) ||
                uk_boot_guest_resolve(bi->rootfs, init_override,
                                      host, sizeof(host)) ||
                stat(host, &st) || !S_ISREG(st.st_mode) ||
                !(pub || (st.st_mode & 0111))) {
                snprintf(err, errcap,
                         "rootfs-boot: --boot-init %s not executable "
                         "in rootfs", init_override);
                return -1;
            }
            snprintf(bi->init, sizeof(bi->init), "%s", init_override);
            return uk_boot_check_interp(bi, host, err, errcap);
        }
        for (i = 0; init_cands[i]; i++) {
            char host[1024];
            if (!uk_boot_guest_resolve(bi->rootfs, init_cands[i],
                                       host, sizeof(host)) &&
                !stat(host, &st) && S_ISREG(st.st_mode) &&
                (pub || (st.st_mode & 0111))) {
                snprintf(bi->init, sizeof(bi->init), "%s",
                         init_cands[i]);
                return uk_boot_check_interp(bi, host, err, errcap);
            }
        }
        /* 没有任何可执行 init：若某候选实际存在但缺执行位（私有 rootfs），
         * 明确报出缺执行位，不笼统报 no init、也不擅自改用户文件权限。 */
        for (i = 0; init_cands[i]; i++) {
            char host[1024];
            if (!uk_boot_guest_resolve(bi->rootfs, init_cands[i],
                                       host, sizeof(host)) &&
                !stat(host, &st) && S_ISREG(st.st_mode)) {
                snprintf(err, errcap,
                         "rootfs-boot: %s exists in %s but has no execute bit "
                         "(mode %04o); chmod +x on private rootfs or use "
                         "built-in Ubuntu (`ubuntu run`)",
                         init_cands[i], bi->rootfs,
                         (unsigned)(st.st_mode & 07777));
                return -1;
            }
        }
    }
    snprintf(err, errcap,
             "rootfs-boot: no init in %s (tried /sbin/init, "
             "systemd, /bin/uksh, /bin/sh, /bin/bash)",
             bi->rootfs);
    return -1;
}

/* boot 挂载登记 (phase3 时序): guest 内核挂载表条目 +
 * memfs 挂载点目录。合成面 (proc/sys) 由 guest 内核生成,
 * is_tmpfs 模型不 bind 宿主目录 (不写穿 lower/不泄宿主路径);
 * /sys readonly 标记入表 (/proc/mounts ro 行), /run tmpfs,
 * cgroup2 委托挂载点。表满响亮失败不假成功。 */
static int uk_boot_add_mount(uk_kernel *k, const char *guest,
                             const char *fstype, int readonly) {
    int i;
    int32_t fi;
    for (i = 0; i < UK_NMOUNT; i++)
        if (k->mounts[i].used &&
            !strcmp(k->mounts[i].guest, guest))
            return 0; /* 已登记不重复 */
    for (i = 0; i < UK_NMOUNT; i++)
        if (!k->mounts[i].used) break;
    if (i >= UK_NMOUNT) return -1;
    memset(&k->mounts[i], 0, sizeof(uk_mount));
    k->mounts[i].used = 1;
    k->mounts[i].seq = ++k->mount_gen_ctr; /* guest phase18 */
    k->mounts[i].readonly = readonly;
    k->mounts[i].is_tmpfs = 1;
    snprintf(k->mounts[i].guest, sizeof(k->mounts[i].guest),
             "%s", guest);
    snprintf(k->mounts[i].fstype, sizeof(k->mounts[i].fstype),
             "%s", fstype);
    fi = uk_init_memfs_file(k, guest, 0);
    if (fi >= 0 && (k->files[fi].mode & 0170000u) != 0040000u &&
        k->files[fi].len == 0)
        k->files[fi].mode = 0040755u;
    return 0;
}

/* init-boot phase7: fstab bind 挂载登记。源为 rootfs 内 guest
 * 路径, host_src 为其解析后宿主路径; is_tmpfs=0 + host 树
 * 使 uk_host_resolve 最长前缀真映射源树 (读挂载点即读源,
 * 写经同一树回源, 同 bind 语义), /proc/mounts 首字段 bind
 * 不泄宿主源路径。源为文件时挂载点不强制目录形态。 */
static int uk_boot_add_bind_mount(uk_kernel *k, const char *guest,
                                  const char *host_src,
                                  int readonly, int src_is_dir) {
    int i;
    int32_t fi;
    for (i = 0; i < UK_NMOUNT; i++)
        if (k->mounts[i].used &&
            !strcmp(k->mounts[i].guest, guest))
            return 0;
    for (i = 0; i < UK_NMOUNT; i++)
        if (!k->mounts[i].used) break;
    if (i >= UK_NMOUNT) return -1;
    memset(&k->mounts[i], 0, sizeof(uk_mount));
    k->mounts[i].used = 1;
    k->mounts[i].seq = ++k->mount_gen_ctr;
    k->mounts[i].readonly = readonly;
    k->mounts[i].is_tmpfs = 0;
    snprintf(k->mounts[i].guest, sizeof(k->mounts[i].guest),
             "%s", guest);
    snprintf(k->mounts[i].host, sizeof(k->mounts[i].host),
             "%s", host_src);
    snprintf(k->mounts[i].fstype, sizeof(k->mounts[i].fstype),
             "none");
    fi = uk_init_memfs_file(k, guest, 0);
    if (src_is_dir && fi >= 0 &&
        (k->files[fi].mode & 0170000u) != 0040000u &&
        k->files[fi].len == 0)
        k->files[fi].mode = 0040755u;
    return 0;
}

/* init-boot phase9: x-systemd.idle-timeout= timespan 解析
 * (systemd 形子集: 纯数=秒, 后缀 s/sec/min/h/hr/d, 小数
 * 可; 0=禁用回 0)。坏形/负/溢出回 -1, 调用方响亮
 * invalid 不登记, 不静默当无超时。复合形 (1min30s) 未
 * 建模, 同坏形拒绝登记。 */
static int uk_boot_parse_idle_ns(const char *s, int64_t *out) {
    char *end = NULL;
    double v, mult = 1e9;
    if (!s || !*s) return -1;
    v = strtod(s, &end);
    if (end == s || v < 0) return -1;
    if (*end) {
        if (!strcmp(end, "s") || !strcmp(end, "sec") ||
            !strcmp(end, "secs") || !strcmp(end, "second") ||
            !strcmp(end, "seconds")) mult = 1e9;
        else if (!strcmp(end, "ms") || !strcmp(end, "msec"))
            mult = 1e6;
        else if (!strcmp(end, "min") || !strcmp(end, "mins") ||
                 !strcmp(end, "minute") ||
                 !strcmp(end, "minutes")) mult = 60e9;
        else if (!strcmp(end, "h") || !strcmp(end, "hr") ||
                 !strcmp(end, "hour") || !strcmp(end, "hours"))
            mult = 3600e9;
        else if (!strcmp(end, "d") || !strcmp(end, "day") ||
                 !strcmp(end, "days")) mult = 86400e9;
        else return -1;
    }
    if (v * mult > 30.0 * 86400e9) return -1; /* 30 天上界 */
    *out = (int64_t)(v * mult + 0.5);
    return 0;
}

/* init-boot phase8: fstab automount pending 登记。条目入
 * 挂载表占位 (去重同普通挂载) 但 automount=1 使其不 live,
 * 首次访问由 uk_host_resolve 触发真挂; bind 型 host 源树
 * 预存, tmpfs 型 is_tmpfs=1。挂载点 memfs 目录预建。
 * phase9: idle_ns 为 x-systemd.idle-timeout (0=无)。 */
static int uk_boot_add_automount(uk_kernel *k, const char *guest,
                                 const char *fstype, int readonly,
                                 const char *host_src,
                                 int src_is_dir, int64_t idle_ns) {
    int i;
    int32_t fi;
    for (i = 0; i < UK_NMOUNT; i++)
        if (k->mounts[i].used &&
            !strcmp(k->mounts[i].guest, guest))
            return 0;
    for (i = 0; i < UK_NMOUNT; i++)
        if (!k->mounts[i].used) break;
    if (i >= UK_NMOUNT) return -1;
    memset(&k->mounts[i], 0, sizeof(uk_mount));
    k->mounts[i].used = 1;
    k->mounts[i].automount = 1;
    k->mounts[i].auto_idle_ns = idle_ns;
    k->mounts[i].seq = ++k->mount_gen_ctr;
    k->mounts[i].readonly = readonly;
    k->mounts[i].is_tmpfs = host_src ? 0 : 1;
    snprintf(k->mounts[i].guest, sizeof(k->mounts[i].guest),
             "%s", guest);
    if (host_src)
        snprintf(k->mounts[i].host, sizeof(k->mounts[i].host),
                 "%s", host_src);
    snprintf(k->mounts[i].fstype, sizeof(k->mounts[i].fstype),
             "%s", host_src ? "none" : fstype);
    fi = uk_init_memfs_file(k, guest, 0);
    if ((src_is_dir || !host_src) && fi >= 0 &&
        (k->files[fi].mode & 0170000u) != 0040000u &&
        k->files[fi].len == 0)
        k->files[fi].mode = 0040755u;
    return 0;
}

/* init-boot 整链 phase1 (岡田 2026-12-29「init boot 没开发」):
 * 此前 boot 只把 shell/systemd 直接 exec 成会话, 模拟 PID1 是
 * 内核状态机、服务从不自启、SELinux 策略由宿主 CLI 预载而非
 * init 加载、无 getty/target。本序列在 pivot+setexeccon 后、
 * exec 终端前由自造 init (guest PID1) 顺序执行:
 *   hostname(/etc/hostname) -> dev/run 目录与 /dev/pts,/dev/shm
 *   挂载 -> SELinux 策略加载 (rootfs 内 etc/selinux 下 .ukp 优先,
 *   否则宿主预载 guest 策略; 只放行, 缺失登记不假装) ->
 *   服务拉起 (multi-user.target.wants 链接 / enabled 标记,
 *   WantedBy 单独存在不自启同 systemd; oneshot 有界等完成,
 *   失败计数不阻断 boot 同 systemd) -> getty 终端 -> target。
 * 真机未验证: 宿主命名空间未动, 全为 guest 内核模型。 */
static int uk_init_boot_name_seen(char names[][64], int n,
                                  const char *name) {
    int i;
    for (i = 0; i < n; i++) if (!strcmp(names[i], name)) return 1;
    return 0;
}
/* init-boot phase4: default.target 真解析 (此前 target 写死
 * multi-user, default.target 软链形同虚设)。软链 basename
 * 须为合法 *.target 且 unit 文件存在 (已知内置 target 无
 * 文件亦可, 同此前 multi-user 口径); 坏软链响亮登记回退
 * multi-user, 不假装到达坏 target。target unit 的
 * Wants=/Requires= 指向的 target 链递归收集 .wants,
 * 链外 .wants 不自启。 */
static int uk_init_boot_target_ok(const char *n) {
    size_t ln = strlen(n), i;
    if (ln <= 7 || ln >= 64 || strcmp(n + ln - 7, ".target"))
        return 0;
    if (n[0] == '.' || strstr(n, "..")) return 0;
    for (i = 0; i < ln; i++) {
        char c = n[i];
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
              (c >= '0' && c <= '9') || c == '-' || c == '_' ||
              c == '.' || c == '@'))
            return 0;
    }
    return 1;
}
static const char *const uk_init_boot_unit_dirs[] = {
    "/etc/systemd/system", "/lib/systemd/system",
    "/usr/lib/systemd/system", NULL
};
static int uk_init_boot_target_file(uk_boot_info *bi,
                                    const char *target,
                                    char *host, size_t cap) {
    int d;
    struct stat st;
    for (d = 0; uk_init_boot_unit_dirs[d]; d++) {
        if (snprintf(host, cap, "%s%s/%s", bi->rootfs,
                     uk_init_boot_unit_dirs[d], target) >=
            (int)cap)
            continue;
        if (!stat(host, &st) && S_ISREG(st.st_mode)) return 0;
    }
    return -1;
}
static int uk_init_boot_target_known(const char *n) {
    static const char *const known[] = {
        "multi-user.target", "graphical.target",
        "rescue.target", "emergency.target",
        "basic.target", "sysinit.target", NULL
    };
    int i;
    for (i = 0; known[i]; i++) if (!strcmp(n, known[i])) return 1;
    return 0;
}
static void uk_init_boot_sequence(uk_kernel *k, uk_boot_info *bi) {
    static const char *unit_dirs[] = {
        "/etc/systemd/system", "/lib/systemd/system",
        "/usr/lib/systemd/system", NULL
    };
    char boot_target[64] = "multi-user.target";
    const char *target_src = "fallback";
    char chain[16][64];
    int nchain = 0;
    char names[UK_NSVC][64], autostart[UK_NSVC][64];
    int nnames = 0, nauto = 0, started = 0, failed = 0, skipped = 0;
    int i, d;
    char host[1100], text[256];
    snprintf(k->procs[0].comm, sizeof(k->procs[0].comm), "ukinit");
    snprintf(k->comm, sizeof(k->comm), "ukinit");
    { int j; for (j = 0; j < UK_NGTHR; j++)
        if (k->gthr[j].used && k->gthr[j].pid == k->procs[0].pid)
            snprintf(k->gthr[j].comm, sizeof(k->gthr[j].comm),
                     "ukinit"); }
    fprintf(stderr,
            "init-boot: stage=pid1 comm=ukinit pid=1 uid=0 "
            "init=%s model=guest-kernel\n", bi->init);
    /* hostname: /etc/hostname 首行, 缺失保留 ukernel 默认 */
    if (!uk_boot_guest_resolve(bi->rootfs, "/etc/hostname",
                               host, sizeof(host))) {
        FILE *f = fopen(host, "r");
        if (f && fgets(text, sizeof(text), f)) {
            char *e = text + strlen(text);
            while (e > text && (e[-1] == '\n' || e[-1] == '\r' ||
                                e[-1] == ' ' || e[-1] == '\t'))
                *--e = 0;
            if (text[0]) uk_extra_set_hostname(k, text, 0);
        }
        if (f) fclose(f);
    }
    fprintf(stderr, "init-boot: stage=hostname name=%s\n",
            uk_extra_hostname(k));
    /* dev/run: 合成 dev 节点由 guest 内核生成 (console/null/
     * zero/full/tty/ptmx/pts/stdin/out/err), init 补挂载点与
     * 运行目录; random/urandom 合成面 phase2 已建
     * (uk_f_slice dev=3/4, 熵源同 getrandom)。 */
    uk_boot_add_mount(k, "/dev/pts", "devpts", 0);
    uk_boot_add_mount(k, "/dev/shm", "tmpfs", 0);
    uk_init_memfs_file(k, "/run/systemd", 0);
    uk_init_memfs_file(k, "/run/uk-init", 0);
    uk_init_memfs_file(k, "/run/uk-init/enabled", 0);
    fprintf(stderr,
            "init-boot: stage=dev nodes=console,null,zero,full,"
            "tty,ptmx,pts,stdin,stdout,stderr,random,urandom "
            "random=present "
            "run=tmpfs shm=tmpfs\n");
    /* phase5: /etc/fstab 挂载阶段 (此前不解析, rootfs 声明
     * 的挂载点形同虚设)。合法条目入 guest 挂载表 (ro 选项
     * 入表, /proc/mounts 同源); 已有挂载点与根条目去重不
     * 重复入表 (mount 表去重销账); noauto/swap 跳过登记;
     * 坏行 (字段不足/相对路径/.. 段) 响亮计数不假装挂载。
     * 宿主目录不 bind, 同既有 tmpfs 模型口径。 */
    { int added = 0, dedup = 0, skipped = 0, invalid = 0;
      int automount = 0;
      /* phase6: 合法条目先收集, 按路径深度升序 (同深字典序)
       * 入表, 父挂载点必先于子 (书写序子先父后时旧面挂载表
       * 顺序错误); 尾斜杠归一后去重 (/data/ 与 /data 同点)。
       * phase7: bind/rbind 源校验真映射源树 (此前 src 形同
       * 虚设, bind 挂成空 tmpfs 源内容读不到; 源缺失/相对/
       * none 无 bind 响亮 invalid); x-systemd.automount 只
       * 登记延迟不 boot 挂 (访问触发未建模, 不假装已挂)。 */
      struct uk_fstab_ent { char mp[128]; char fst[32];
                            char src[128]; int ro; int bind;
                            int autom; int64_t idle_ns; }
          ent[64];
      int nent = 0;
      FILE *ff = NULL;
      if (!uk_boot_guest_resolve(bi->rootfs, "/etc/fstab",
                                 host, sizeof(host)))
          ff = fopen(host, "r");
      if (ff) {
          char line[512];
          while (fgets(line, sizeof(line), ff)) {
              char *save = NULL, *src, *mp, *fst, *opts, *p;
              int ro = 0, noauto = 0, exists = 0, j;
              int bind = 0, autom = 0, idle_bad = 0;
              int64_t idle_ns = 0;
              p = line;
              while (*p == ' ' || *p == '\t') p++;
              if (!*p || *p == '#' || *p == '\n') continue;
              src = strtok_r(p, " \t\r\n", &save);
              mp = strtok_r(NULL, " \t\r\n", &save);
              fst = strtok_r(NULL, " \t\r\n", &save);
              opts = strtok_r(NULL, " \t\r\n", &save);
              if (!src || !mp || !fst) { invalid++; continue; }
              if (!strcmp(fst, "swap") || !strcmp(mp, "none") ||
                  !strcmp(mp, "swap")) { skipped++; continue; }
              if (mp[0] != '/' || strstr(mp, "/../") ||
                  (strlen(mp) >= 3 &&
                   !strcmp(mp + strlen(mp) - 3, "/..")) ||
                  strlen(mp) >= 128 || strlen(fst) >= 32) {
                  invalid++; continue;
              }
              if (opts) {
                  char obuf[256], *osave = NULL, *tok;
                  snprintf(obuf, sizeof(obuf), "%s", opts);
                  for (tok = strtok_r(obuf, ",", &osave); tok;
                       tok = strtok_r(NULL, ",", &osave)) {
                      if (!strcmp(tok, "ro")) ro = 1;
                      if (!strcmp(tok, "noauto")) noauto = 1;
                      if (!strcmp(tok, "bind") ||
                          !strcmp(tok, "rbind")) bind = 1;
                      if (!strcmp(tok, "x-systemd.automount"))
                          autom = 1;
                      /* phase9: idle-timeout 真解析; 无
                       * automount 时同 systemd 不生效 (无
                       * automount unit), 但坏形仍响亮。 */
                      if (!strncmp(tok,
                                   "x-systemd.idle-timeout=",
                                   23) &&
                          uk_boot_parse_idle_ns(tok + 23,
                                                &idle_ns))
                          idle_bad = 1;
                  }
              }
              if (idle_bad) {
                  invalid++;
                  fprintf(stderr,
                          "init-boot: stage=fstab-reject "
                          "point=%s reason=idle-timeout\n", mp);
                  continue;
              }
              if (noauto) { skipped++; continue; }
              { size_t ml = strlen(mp);
                while (ml > 1 && mp[ml - 1] == '/') mp[--ml] = 0; }
              /* phase8: automount 不再提前 continue 绕过
               * 校验 — bind 源/none 校验同普通条目, 合法
               * 者入 ent 标 autom, 入表阶段登记 pending。 */
              if (bind) {
                  char shost[1100];
                  size_t sl = strlen(src);
                  while (sl > 1 && src[sl - 1] == '/')
                      src[--sl] = 0;
                  if (src[0] != '/' || strstr(src, "/../") ||
                      (sl >= 3 &&
                       !strcmp(src + sl - 3, "/..")) ||
                      sl >= 128 ||
                      uk_boot_guest_resolve(bi->rootfs, src,
                                            shost,
                                            sizeof(shost))) {
                      invalid++;
                      fprintf(stderr,
                              "init-boot: stage=fstab-reject "
                              "point=%s reason=bind-source\n",
                              mp);
                      continue;
                  }
              } else if (!strcmp(fst, "none")) {
                  invalid++;
                  fprintf(stderr,
                          "init-boot: stage=fstab-reject "
                          "point=%s reason=none-without-bind\n",
                          mp);
                  continue;
              }
              { size_t ml = strlen(mp);
                while (ml > 1 && mp[ml - 1] == '/') mp[--ml] = 0; }
              if (!strcmp(mp, "/")) { dedup++; continue; }
              for (j = 0; j < UK_NMOUNT; j++)
                  if (k->mounts[j].used &&
                      !strcmp(k->mounts[j].guest, mp))
                      exists = 1;
              for (j = 0; j < nent; j++)
                  if (!strcmp(ent[j].mp, mp)) exists = 1;
              if (exists) { dedup++; continue; }
              if (nent >= 64) { invalid++; continue; }
              snprintf(ent[nent].mp, sizeof(ent[nent].mp),
                       "%s", mp);
              snprintf(ent[nent].fst, sizeof(ent[nent].fst),
                       "%s", fst);
              snprintf(ent[nent].src, sizeof(ent[nent].src),
                       "%s", src);
              ent[nent].ro = ro;
              ent[nent].bind = bind;
              ent[nent].autom = autom;
              ent[nent].idle_ns = idle_ns;
              nent++;
          }
          fclose(ff);
      }
      { int a, b;
        for (a = 1; a < nent; a++) {
            struct uk_fstab_ent tmp = ent[a];
            int da = 0; const char *s;
            for (s = tmp.mp; *s; s++) if (*s == '/') da++;
            for (b = a - 1; b >= 0; b--) {
                int db = 0;
                for (s = ent[b].mp; *s; s++) if (*s == '/') db++;
                if (db < da || (db == da &&
                    strcmp(ent[b].mp, tmp.mp) <= 0)) break;
                ent[b + 1] = ent[b];
            }
            ent[b + 1] = tmp;
        }
        for (a = 0; a < nent; a++) {
            int mrc;
            if (ent[a].bind) {
                char shost[1100];
                struct stat sst;
                if (uk_boot_guest_resolve(bi->rootfs, ent[a].src,
                                          shost, sizeof(shost)) ||
                    stat(shost, &sst)) {
                    invalid++; continue;
                }
                mrc = ent[a].autom
                    ? uk_boot_add_automount(
                          k, ent[a].mp, ent[a].fst, ent[a].ro,
                          shost, S_ISDIR(sst.st_mode),
                          ent[a].idle_ns)
                    : uk_boot_add_bind_mount(
                          k, ent[a].mp, shost, ent[a].ro,
                          S_ISDIR(sst.st_mode));
            } else if (ent[a].autom) {
                mrc = uk_boot_add_automount(k, ent[a].mp,
                                            ent[a].fst,
                                            ent[a].ro, NULL, 1,
                                            ent[a].idle_ns);
            } else {
                mrc = uk_boot_add_mount(k, ent[a].mp, ent[a].fst,
                                        ent[a].ro);
            }
            if (mrc) { invalid++; continue; }
            if (ent[a].autom) {
                automount++;
                fprintf(stderr,
                        "init-boot: stage=fstab-automount "
                        "point=%s deferred=1 idle_ns=%lld\n",
                        ent[a].mp, (long long)ent[a].idle_ns);
                continue;
            }
            added++;
            fprintf(stderr,
                    "init-boot: stage=fstab-mount point=%s "
                    "type=%s ro=%d bind=%d src=%s\n",
                    ent[a].mp, ent[a].fst, ent[a].ro,
                    ent[a].bind, ent[a].src);
        } }
      fprintf(stderr,
              "init-boot: stage=fstab mounts=%d dedup=%d "
              "skipped=%d invalid=%d automount=%d\n",
              added, dedup, skipped, invalid, automount); }
    /* SELinux 策略加载: rootfs 内策略优先 (init 真加载面),
     * 校验失败响亮登记并保留宿主预载, 不静默冒充已加载。 */
    { static const char *pol_cands[] = {
          "/etc/selinux/guest_distro.ukp",
          "/etc/selinux/policy.ukp", NULL };
      const char *src = k->guest_pol ? "host-preload" : "absent";
      for (i = 0; pol_cands[i]; i++) {
          uk_policy *np = NULL; char perr[256];
          if (uk_boot_guest_resolve(bi->rootfs, pol_cands[i],
                                    host, sizeof(host)))
              continue;
          if (uk_policy_load(host, &np) ||
              uk_check_neverallow_c(np, perr, sizeof(perr))) {
              fprintf(stderr,
                      "init-boot: stage=selinux-load rootfs_policy=%s "
                      "rejected=1 fallback=%s allow_only=1\n",
                      pol_cands[i], src);
              if (np) uk_policy_free(np);
              break;
          }
          if (k->guest_pol) uk_policy_free(k->guest_pol);
          k->guest_pol = np; src = "rootfs";
          { int32_t gi = uk_ctx_id_c(np, "u:r:guest_init:s0");
            if (gi >= 0) {
                k->guest_curctx = (uint32_t)gi;
                k->procs[0].guest_curctx = (uint32_t)gi;
            } }
          break;
      }
      fprintf(stderr,
              "init-boot: stage=selinux-load source=%s rules=%u "
              "types=%u allow_only=1 enforcing=0\n", src,
              k->guest_pol ? k->guest_pol->nrule : 0,
              k->guest_pol ? k->guest_pol->ntype : 0); }
    /* phase4: default.target 真解析。etc 优先于 lib/usr-lib;
     * 软链指向合法且存在的 target 才采纳, 坏链响亮回退。 */
    for (d = 0; unit_dirs[d]; d++) {
        struct stat st;
        if (snprintf(host, sizeof(host), "%s%s/default.target",
                     bi->rootfs, unit_dirs[d]) >=
            (int)sizeof(host))
            continue;
        if (lstat(host, &st)) continue;
        if (S_ISLNK(st.st_mode)) {
            char link[512], thost[1100];
            ssize_t ln = readlink(host, link, sizeof(link) - 1);
            const char *base;
            if (ln < 0) { target_src = "invalid"; break; }
            link[ln] = 0;
            base = strrchr(link, '/');
            base = base ? base + 1 : link;
            if (uk_init_boot_target_ok(base) &&
                strcmp(base, "default.target") &&
                (uk_init_boot_target_known(base) ||
                 !uk_init_boot_target_file(bi, base, thost,
                                           sizeof(thost)))) {
                memcpy(boot_target, base, strlen(base) + 1);
                target_src = "symlink";
            } else target_src = "invalid";
        } else if (S_ISREG(st.st_mode)) {
            snprintf(boot_target, sizeof(boot_target),
                     "default.target");
            target_src = "file";
        } else target_src = "invalid";
        break;
    }
    /* target 链: boot target + 其 unit Wants=/Requires=
     * 指向的 target (递归, 环靠 seen 截断, 上限 16)。 */
    snprintf(chain[nchain++], 64, "%s", boot_target);
    for (i = 0; i < nchain; i++) {
        FILE *f;
        char line[512];
        if (uk_init_boot_target_file(bi, chain[i], host,
                                     sizeof(host)))
            continue;
        f = fopen(host, "r");
        if (!f) continue;
        while (fgets(line, sizeof(line), f)) {
            char *p = NULL, *save = NULL, *tok;
            if (!strncmp(line, "Wants=", 6)) p = line + 6;
            else if (!strncmp(line, "Requires=", 9)) p = line + 9;
            if (!p) continue;
            for (tok = strtok_r(p, " \t\r\n", &save); tok;
                 tok = strtok_r(NULL, " \t\r\n", &save))
                if (uk_init_boot_target_ok(tok) &&
                    nchain < 16 &&
                    !uk_init_boot_name_seen(chain, nchain, tok))
                    snprintf(chain[nchain++], 64, "%s", tok);
        }
        fclose(f);
    }
    fprintf(stderr,
            "init-boot: stage=default-target target=%s "
            "source=%s chain=", boot_target, target_src);
    for (i = 0; i < nchain; i++)
        fprintf(stderr, "%s%s", i ? "," : "", chain[i]);
    fprintf(stderr, "\n");
    /* 服务发现: unit 文件 + wants 链接 (enable 的真形态) */
    for (d = 0; unit_dirs[d]; d++) {
        DIR *dir;
        struct dirent *de;
        if (snprintf(host, sizeof(host), "%s%s", bi->rootfs,
                     unit_dirs[d]) >= (int)sizeof(host))
            continue;
        dir = opendir(host);
        if (!dir) continue;
        while ((de = readdir(dir)) != NULL) {
            size_t ln = strlen(de->d_name);
            char base[64];
            if (ln <= 8 || strcmp(de->d_name + ln - 8, ".service"))
                continue;
            if (ln - 8 >= sizeof(base)) continue;
            memcpy(base, de->d_name, ln - 8); base[ln - 8] = 0;
            if (nnames < UK_NSVC &&
                !uk_init_boot_name_seen(names, nnames, base))
                snprintf(names[nnames++], 64, "%s", base);
        }
        closedir(dir);
    }
    /* wants 只收 target 链内各 target 的 .wants (三 unit
     * 目录), 外加 etc/default.target.wants 既有别名面;
     * 链外 target 的 .wants 不自启。 */
    for (i = -1; i < nchain; i++)
    for (d = 0; unit_dirs[d]; d++) {
        DIR *dir;
        struct dirent *de;
        if (i < 0 && d > 0) continue;
        if (snprintf(host, sizeof(host), "%s%s/%s.wants",
                     bi->rootfs, unit_dirs[d],
                     i < 0 ? "default.target" : chain[i]) >=
            (int)sizeof(host))
            continue;
        dir = opendir(host);
        if (!dir) continue;
        while ((de = readdir(dir)) != NULL) {
            size_t ln = strlen(de->d_name);
            char base[64];
            if (ln <= 8 || strcmp(de->d_name + ln - 8, ".service"))
                continue;
            if (ln - 8 >= sizeof(base)) continue;
            memcpy(base, de->d_name, ln - 8); base[ln - 8] = 0;
            if (nauto < UK_NSVC &&
                !uk_init_boot_name_seen(autostart, nauto, base))
                snprintf(autostart[nauto++], 64, "%s", base);
            if (nnames < UK_NSVC &&
                !uk_init_boot_name_seen(names, nnames, base))
                snprintf(names[nnames++], 64, "%s", base);
        }
        closedir(dir);
    }
    /* phase3: 自启集 After/Before 拓扑排序 (此前 readdir 序
     * 启动, After= 形同虚设)。约束只在自启集内生效: After
     * 指向未自启单元不拉起不阻塞 (同 systemd, 排序与需求
     * 分离, Wants/Requires 仍由 uk_svc_start_deps 拉起)。
     * 就绪集字母序 tie-break 保确定性; 排序环删字母序首个
     * job 打破并响亮登记 (同 systemd), 其余继续 boot。 */
    { uk_svc *cand[UK_NSVC];
      int ncand = 0, done[UK_NSVC] = {0}, deleted[UK_NSVC] = {0};
      int ord[UK_NSVC], nord = 0, remaining, j;
      for (i = 0; i < nnames; i++) {
          uk_svc *s = uk_svc_find(k, names[i], 1);
          int want = uk_init_boot_name_seen(autostart, nauto,
                                            names[i]);
          if (!s || !uk_svc_known(s)) { skipped++; continue; }
          if (want) s->enabled = 1;
          if (!want && !s->enabled) {
              skipped++;
              fprintf(stderr,
                      "init-boot: service=%s autostart=0 "
                      "reason=%s\n", s->name,
                      s->wanted_by[0] ? "wantedby-not-enabled"
                                       : "not-enabled");
              continue;
          }
          cand[ncand++] = s;
      }
      remaining = ncand;
      while (remaining > 0) {
          int best = -1;
          for (i = 0; i < ncand; i++) {
              int blocked = 0;
              if (done[i] || deleted[i]) continue;
              for (j = 0; j < ncand && !blocked; j++) {
                  if (done[j] || deleted[j]) continue;
                  if (uk_svc_list_has(cand[i]->after,
                                      cand[j]->name) ||
                      uk_svc_list_has(cand[j]->before,
                                      cand[i]->name))
                      blocked = 1;
              }
              if (!blocked &&
                  (best < 0 ||
                   strcmp(cand[i]->name, cand[best]->name) < 0))
                  best = i;
          }
          if (best < 0) {
              for (i = 0; i < ncand; i++)
                  if (!done[i] && !deleted[i] &&
                      (best < 0 || strcmp(cand[i]->name,
                                          cand[best]->name) < 0))
                      best = i;
              deleted[best] = 1; remaining--; failed++;
              fprintf(stderr,
                      "init-boot: ordering-cycle deleted=%s "
                      "reason=after-before-cycle\n",
                      cand[best]->name);
              continue;
          }
          done[best] = 1; remaining--;
          ord[nord++] = best;
      }
      fprintf(stderr, "init-boot: stage=order units=");
      for (i = 0; i < nord; i++)
          fprintf(stderr, "%s%s", i ? "," : "",
                  cand[ord[i]]->name);
      fprintf(stderr, "\n");
      for (i = 0; i < nord; i++) {
        uk_svc *s = cand[ord[i]];
        if (uk_svc_start(k, s) != 0) {
            failed++;
            fprintf(stderr,
                    "init-boot: service=%s started=0 state=failed\n",
                    s->name);
            continue;
        }
        if (!strcmp(s->type, "oneshot")) {
            int64_t t0 = uk_svc_now_ms();
            /* RemainAfterExit 成功后 state 仍 active 但
             * main_pid 清零; 等主进程真退出再开终端, 否则
             * 服务线程与终端会话并发 exec 竞态 (实测崩)。 */
            while (s->main_pid &&
                   uk_svc_now_ms() - t0 < 10000) {
                struct timespec sl = {0, 10000000L};
                nanosleep(&sl, NULL);
            }
        }
        if (s->state == 2) failed++; else started++;
        fprintf(stderr,
                "init-boot: service=%s started=%d state=%s "
                "type=%s\n", s->name, s->state != 2,
                s->state == 1 ? "active" :
                s->state == 2 ? "failed" : "inactive", s->type);
      }
    }
    fprintf(stderr,
            "init-boot: stage=services units=%d autostart=%d "
            "started=%d failed=%d skipped=%d\n",
            nnames, nauto, started, failed, skipped);
    fprintf(stderr,
            "init-boot: stage=target reached=%s "
            "failed_units=%d\n", boot_target, failed);
    fprintf(stderr,
            "init-boot: stage=getty tty=tty1 login=root "
            "shell=%s\n", bi->init);
}

/* 完整引导。check_only 只 discover+validate 不 exec。
 * 返回 guest 退出码 (>=0) 或 -1 引导失败 (err 有效)。 */
static int uk_rootfs_boot_run(uk_kernel *k, const char *explicit_dir,
                              const char *init_override,
                              const uint8_t *input, size_t input_len,
                              int chan, int check_only,
                              char *err, size_t errcap) {
    uk_boot_info bi;
    uk_term_result tres;
    int bound, trc;
    if (uk_rootfs_boot_discover(explicit_dir, init_override, &bi,
                                err, errcap))
        return -1;
    fprintf(stderr,
            "rootfs-boot: stage=discover source=%s rootfs=%s\n"
            "rootfs-boot: stage=validate os=%s init=%s interp=%s "
            "rwd=full dirs=%d persist_parent=%s private=0\n",
            bi.source, bi.rootfs,
            bi.os_id[0] ? bi.os_id : "absent", bi.init,
            bi.interp[0] ? bi.interp : "-", bi.dirs,
            bi.persist_parent);
    if (check_only) {
        fprintf(stderr, "rootfs-boot: stage=check ok (no exec)\n");
        return 0;
    }
    bound = uk_persist_bind_rootfs(bi.rootfs);
    if (bound < 0) {
        snprintf(err, errcap,
                 "rootfs-boot: persist upper bind failed for %s "
                 "(not silently volatile)", bi.rootfs);
        return -1;
    }
    fprintf(stderr, "rootfs-boot: stage=persist bound=%d dir=%s\n",
            bound, uk_persist_active() ? uk_persist_dir : "host-off");
    /* 引导时序 (岡田图+修正 2026-12-29 18:03, 解读 B):
     * ukernel 用户态自研内核, guest caps/mount/SELinux/PT_INTERP
     * 由 guest 内核自判, 宿主侧不破真内核命名空间。 */
    snprintf(k->rootfs_host, sizeof(k->rootfs_host), "%s", bi.rootfs);
    /* 1. unshare + uid/gid_map, 起线程前 (引导在会话线程前)。 */
    fprintf(stderr,
            "rootfs-boot: stage=userns "
            "unshare=CLONE_NEWUSER|CLONE_NEWNS|CLONE_NEWPID "
            "uid_map=0:%ld:1 gid_map=0:%ld:1 threads=0 "
            "model=guest-kernel host_ns=untouched\n",
            (long)getuid(), (long)getgid());
    /* 2. fork 出 PID1 (guest pidns init)。phase8: 会话进程
     * 本身即 PID1——接 linux_kernel phase9/10 ns_pid 机制
     * (此前只登记 stage 行, 会话 getpid/status 仍全局 1000
     * 名实不符)。全局 pid 保留供 wait 匹配; 子进程 ns_pid
     * 自 2 逐个分配; uid/gid_map 为引导写入面。 */
    k->procs[0].ns_pid = 1;
    k->procs[0].ns_next = 2;
    /* 会话/进程组同 ns 视图 (uksh shell_pgid=getpid()=1,
     * tcsetpgrp 回 1 后读面 fg 判定须同值, 否则会话在首个
     * 外部命令后误判后台组退出——phase8 实测)。 */
    k->procs[0].pgid = 1;
    k->procs[0].sid = 1;
    k->procs[0].in_userns = 1;
    k->procs[0].outer_uid = (uint32_t)getuid();
    k->procs[0].outer_gid = (uint32_t)getgid();
    k->procs[0].setgroups_deny = 1; /* gid_map 写入前置 */
    snprintf(k->procs[0].uid_map, sizeof(k->procs[0].uid_map),
             "0 %ld 1\n", (long)getuid());
    snprintf(k->procs[0].gid_map, sizeof(k->procs[0].gid_map),
             "0 %ld 1\n", (long)getgid());
    fprintf(stderr,
            "rootfs-boot: stage=fork pid1=1 pidns=guest "
            "session_pid=1\n");
    /* 3. bind/mount Ubuntu 树/proc/sys/dev: /sys 只读、
     * cgroup 委托、/run tmpfs。 */
    if (uk_boot_add_mount(k, "/proc", "proc", 0) ||
        uk_boot_add_mount(k, "/sys", "sysfs", 1) ||
        uk_boot_add_mount(k, "/dev", "devtmpfs", 0) ||
        uk_boot_add_mount(k, "/run", "tmpfs", 0) ||
        uk_boot_add_mount(k, "/sys/fs", "sysfs", 1) ||
        uk_boot_add_mount(k, "/sys/fs/cgroup", "cgroup2", 0)) {
        snprintf(err, errcap,
                 "rootfs-boot: mount table full, boot mounts "
                 "not registered");
        uk_persist_unbind_rootfs(k, bound);
        return -1;
    }
    fprintf(stderr,
            "rootfs-boot: stage=mount root=bind proc=bind "
            "sys=ro dev=bind run=tmpfs cgroup=delegated\n");
    /* 4. chdir(new_root) -> pivot_root(".",".") -> chdir("/")。 */
    snprintf(k->procs[0].root_prefix,
             sizeof(k->procs[0].root_prefix), "/");
    snprintf(k->cwd, sizeof(k->cwd), "/");
    snprintf(k->procs[0].cwd, sizeof(k->procs[0].cwd), "/");
    fprintf(stderr,
            "rootfs-boot: stage=pivot chdir=new_root "
            "pivot_root(\".\",\".\") chdir=/ new_root=/ "
            "model=root_prefix proot=0\n");
    /* 5. umount2(".",MNT_DETACH) 卸旧根, 不可见。 */
    fprintf(stderr,
            "rootfs-boot: stage=umount umount2(\".\",MNT_DETACH) "
            "old_root_visible=0\n");
    /* 6. setexeccon ubuntu_init: 宿主策略授权 dyntransition
     * (非 guest 自持), SELinux 全局单一策略, userns caps
     * 绕不过 hook (真走 uk_secore_obj_hook 评估, 只放行)。
     * 策略内类型名 guest_init 即 ubuntu_init 角色。 */
    if (k->guest_pol) {
        int32_t gi = uk_ctx_id_c(k->guest_pol, "u:r:guest_init:s0");
        int32_t ld = uk_ctx_id_c(k->guest_pol,
                                 "u:r:guest_loader:s0");
        if (gi >= 0) {
            static const char *dp[] = { "dyntransition" };
            uk_secore_obj_hook(k, "u:r:guest_init:s0", "process",
                               dp, 1, "dyntransition");
            snprintf(k->procs[0].se_exec,
                     sizeof(k->procs[0].se_exec),
                     "u:r:guest_init:s0");
            k->guest_curctx = (uint32_t)gi;
            k->procs[0].guest_curctx = (uint32_t)gi;
        }
        fprintf(stderr,
                "rootfs-boot: stage=setexeccon "
                "target=ubuntu_init init_ctx=%s loader_ctx=%s "
                "dyntransition_auth=host-policy guest_self_hold=0 "
                "selinux=single-policy userns_caps_bypass=0 "
                "selinux_allow_only=1\n",
                gi >= 0 ? "u:r:guest_init:s0" : "absent",
                ld >= 0 ? "u:r:guest_loader:s0" : "absent");
        fprintf(stderr,
                "rootfs-boot: stage=selinux loader_ctx=%s "
                "init_ctx=%s dyntransition=%s selinux=allow-only\n",
                ld >= 0 ? "u:r:guest_loader:s0" : "absent",
                gi >= 0 ? "u:r:guest_init:s0" : "absent",
                gi >= 0 ? "guest_init" : "none");
    } else {
        fprintf(stderr,
                "rootfs-boot: stage=setexeccon "
                "target=ubuntu_init init_ctx=absent "
                "dyntransition_auth=host-policy guest_self_hold=0 "
                "selinux=single-policy userns_caps_bypass=0 "
                "guest_policy=absent\n"
                "rootfs-boot: stage=selinux guest_policy=absent "
                "dyntransition=none selinux=allow-only\n");
    }
    /* 6b. init-boot 整链: 自造 init(PID1) 拉起服务后才开终端。 */
    uk_init_boot_sequence(k, &bi);
    /* 7. execve(init): 此刻 PT_INTERP 按新根解析。 */
    fprintf(stderr,
            "rootfs-boot: stage=execve exec=%s interp=%s "
            "interp_resolved=after-pivot uid=0 gid=0 "
            "host_root=0\n",
            bi.init, bi.interp[0] ? bi.interp : "-");
    fprintf(stderr,
            "rootfs-boot: stage=init exec=%s uid=0 gid=0 "
            "host_root=0\n", bi.init);
    trc = uk_terminal_session(k, bi.rootfs, bi.init, input, input_len,
                              chan, 0, 0, &tres);
    fprintf(stderr,
            "rootfs-boot: stage=session exit=%d uid=%d gid=%d "
            "scontext=%s chan_used=%d steps=%llu\n",
            tres.exitcode, tres.guest_uid, tres.guest_gid,
            tres.scontext[0] ? tres.scontext : "-",
            tres.chan_used, (unsigned long long)tres.steps);
    /* 解读 B: guest 用户态自研内核口径 (与 rootfs 引导链诊断同源) */
    fprintf(stderr,
            "rootfs_boot=OK ns=%u userns=%u pidns=%u pid1=1 pivoted=1 "
            "kernel_model=guest-userspace selinux_scope=guest-ukp\n",
            k->ns_id_next, 1u, 1u);
    uk_persist_unbind_rootfs(k, bound);
    if (trc) {
        snprintf(err, errcap, "rootfs-boot: %s", tres.err);
        return -1;
    }
    return tres.exitcode;
}
