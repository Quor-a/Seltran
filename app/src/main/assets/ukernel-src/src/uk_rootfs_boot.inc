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
/* XBIT-FIX36: 长 guest 路径面 (宿主 ld.so 实测 819 字符
 * LD 目录真找到, 无 512 上限; 旧面 preload tok/cand
 * 512、ld.so.conf 目录 256、resolve/host/visited 1024、
 * rwd_walk 1100 截断致长路径假红 path-too-long/
 * needed-missing)。guest 路径帽 2048、host 路径帽
 * 4096 全链同口径, 超帽仍响亮拒不截断冒充。 */
#define UK_BOOT_GUEST_CAP 2048
#define UK_BOOT_HOST_CAP 4096
typedef struct {
    char rootfs[UK_BOOT_HOST_CAP]; /* XBIT-FIX37 */
    char source[16];    /* explicit|env|public */
    char init[UK_BOOT_GUEST_CAP];   /* XBIT-FIX37: 长 guest 路径 */
    char interp[UK_BOOT_GUEST_CAP]; /* PT_INTERP/#! guest 路径, 空=静态/无 */
    char os_id[64];     /* etc/os-release ID=, 空=absent */
    int dirs;           /* 全树目录计数 (深探) */
    char persist_parent[8]; /* ok|host */
    int init_xbit;      /* 1=x 位在, 0=公有 FUSE 无 x 位 ELF 准 */
    unsigned init_mode; /* init 宿主 mode 低 12 位 (诊断) */
    char reason_code[32]; /* XBIT-FIX4: discover 逐点结构化
                           * 失败码, doctor 不解析英文文本 */
    char boot_target[64]; /* boot-chain e2e phase1: 到达的
                           * target, complete 汇总同源 */
    int boot_failed;      /* boot-chain e2e phase1: 失败 unit 数 */
    char boot_degraded[160]; /* boot-chain e2e phase2: degraded
                           * 阶段名逗号名单, 空=全 ok */
    int boot_chain_missing; /* boot-chain e2e phase3: target 链
                           * 内缺失 target 数 */
} uk_boot_info;

/* XBIT-FIX4: 失败码在失败点逐点登记 (fix3 靠 err 子串分类,
 * guest 目录名含 persist/interp 即误判); 文本分类仅作兜底。 */
static void uk_boot_set_code(uk_boot_info *bi, const char *code) {
    if (bi) snprintf(bi->reason_code, sizeof(bi->reason_code),
                     "%s", code);
}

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
    char cur[UK_BOOT_HOST_CAP], rest[UK_BOOT_GUEST_CAP];
    int hops;
    if (!guest || guest[0] != '/' || strlen(guest) >= sizeof(rest))
        return -1;
    snprintf(cur, sizeof(cur), "%s", rootfs);
    snprintf(rest, sizeof(rest), "%s", guest + 1);
    for (hops = 0; hops < 40; hops++) {
        char comp[256], host[UK_BOOT_HOST_CAP];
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
            char tgt[UK_BOOT_GUEST_CAP], joined[UK_BOOT_GUEST_CAP];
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
        uk_boot_set_code(bi, "rwd");
        snprintf(err, errcap,
                 "rootfs-boot: rootfs tree too deep/large at %s",
                 guest);
        return -1;
    }
    if (lstat(host, &st) || !S_ISDIR(st.st_mode) ||
        (st.st_mode & 0700) != 0700) {
        uk_boot_set_code(bi, "rwd");
        snprintf(err, errcap,
                 "rootfs-boot: %s not fully readable/writable/"
                 "deletable (directory mode)", guest);
        return -1;
    }
    bi->dirs++;
    if (depth <= 1 && uk_boot_probe_dir(host)) {
        uk_boot_set_code(bi, "rwd");
        snprintf(err, errcap,
                 "rootfs-boot: %s not fully readable/writable/"
                 "deletable (probe failed)", guest);
        return -1;
    }
    d = opendir(host);
    if (!d) {
        uk_boot_set_code(bi, "rwd");
        snprintf(err, errcap,
                 "rootfs-boot: %s not readable (opendir)", guest);
        return -1;
    }
    while ((de = readdir(d)) != NULL) {
        char chost[UK_BOOT_HOST_CAP], cguest[UK_BOOT_GUEST_CAP];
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
            uk_boot_set_code(bi, "path-too-long");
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
        uk_boot_set_code(bi, "path-too-long");
        snprintf(err, errcap, "rootfs-boot: persist path too long");
        return -1;
    }
    if (!stat(sibling, &st)) {
        if (!S_ISDIR(st.st_mode) || uk_boot_probe_dir(sibling)) {
            uk_boot_set_code(bi, "persist-rwd");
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
        uk_boot_set_code(bi, "persist-parent");
        snprintf(err, errcap, "rootfs-boot: persist parent unknown");
        return -1;
    }
    if (slash == parent) slash[1] = 0; else *slash = 0;
    if (uk_boot_probe_dir(parent)) {
        uk_boot_set_code(bi, "persist-parent");
        snprintf(err, errcap,
                 "rootfs-boot: persist sibling parent %s not "
                 "writable (upper cannot be created in public "
                 "directory)", parent);
        return -1;
    }
    return 0;
}

static void uk_boot_read_os_id(const char *rootfs, char *out, size_t cap) {
    char host[UK_BOOT_HOST_CAP], line[256];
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

/* XBIT-FIX5: interp 一层存在+可读+ELF 仍不够——脚本链第二层
 * 缺失、interp 自身 PT_INTERP 自指/缺失、init/interp 的
 * DT_NEEDED 缺失/文本/不可读旧面全 status=ok 假绿 (探针实测),
 * loader 真 exec 必失败。以下递归校验 interp 链 (深度/环
 * 有界, 同 Linux binfmt 递归口径) 与 DT_NEEDED 闭包 (搜索
 * RUNPATH/RPATH $ORIGIN -> /etc/ld.so.conf[.d] -> 默认目录,
 * 传递依赖同查, 已访去重)。只读校验, 不改 rootfs 写/读/删。 */
#define UK_BOOT_MAX_NEEDED 32
/* XBIT-FIX38: 长 DT_NEEDED/SONAME/版本名/符号名帽。宿主实测
 * 198 字符 soname + 196 字符版本名真链接真跑 rc0, 旧 128
 * 帽假红 needed-not-elf (缺失守卫同误码); NAME_MAX 255
 * 内文件名与任意版本名均须容, 超帽仍响亮拒不截断。 */
#define UK_BOOT_NAME_CAP 512
/* XBIT-FIX39: 斜杠形 needed/vn_file 是 guest 路径而非名字,
 * 帽并入 guest 路径帽 2048 (fix38 登记未并入面); 长路径
 * needed 旧面 needed-not-elf 假红, 缺失/版本守卫同误码。
 * needed/verneed 表改堆分配, 递归深度 32 不胀栈。 */
#define UK_BOOT_NEEDED_CAP UK_BOOT_GUEST_CAP
#define UK_BOOT_MAX_VISITED 256
#define UK_BOOT_MAX_LDCONF 32
typedef struct {
    char visited[UK_BOOT_MAX_VISITED][UK_BOOT_HOST_CAP]; /* 已验对象宿主路径 */
    int nvisited;
    char ldconf[UK_BOOT_MAX_LDCONF][UK_BOOT_GUEST_CAP];    /* guest 目录 */
    int nldconf, ldconf_loaded;
    uint8_t *ldcache;                        /* XBIT-FIX10 */
    long ldcache_n;
    int ldcache_loaded;
    /* XBIT-FIX11: 闭包作用域对象 (guest 路径, 含 init/
     * interp/传递 needed) 与非弱未定义符号登记, 校验末
     * 作用域导出集对账。超限置 overflow 整面跳过登记,
     * 不假红。 */
    char scope[UK_BOOT_MAX_VISITED][UK_BOOT_GUEST_CAP];
    int nscope;
    char undef_cons[1024][UK_BOOT_GUEST_CAP];
    char undef_name[1024][UK_BOOT_NAME_CAP]; /* XBIT-FIX38 */
    int nundef, undef_overflow;
    /* XBIT-FIX17: loader 链祖先 DT_RPATH 栈 (含所属对象
     * origin, $ORIGIN 按所属对象展开)。宿主 ld.so 实测:
     * RPATH 对传递依赖生效, RUNPATH 只对直接依赖; 引用者
     * 有 RUNPATH 时祖先 RPATH 全失效。 */
    char rpath_stack[32][UK_BOOT_GUEST_CAP];
    char rpath_origin[32][UK_BOOT_GUEST_CAP];
    int nrpath;
    /* XBIT-FIX31: env shebang 赋值 LD_LIBRARY_PATH/
     * LD_PRELOAD 作用于 prog 的 loader 面 (doctor 无
     * guest 环境, 赋值是唯一入口; 宿主实测 RUNPATH 面
     * LD 先于 RUNPATH、RPATH 面 RPATH 先于 LD, preload
     * soname 经 LD 搜索、缺失忽略)。ld_cwd 为 env -C
     * 目录 (空元素/相对元素按 cwd)。 */
    char ld_library_path[UK_BOOT_GUEST_CAP];
    char ld_preload[UK_BOOT_GUEST_CAP];
    char ld_cwd[UK_BOOT_GUEST_CAP];
    int ld_library_set, ld_preload_set;
    /* XBIT-FIX32: LD_LIBRARY_PATH 内 $ORIGIN 按主程序
     * 目录展开 (宿主实测传递依赖/preload 传递依赖同
     * 口径, 非引用者目录; RUNPATH/RPATH/needed 名内
     * $ORIGIN 仍按所属/引用对象)。主程序 = 每次 exec
     * 的 ELF 本体 (env/prog/脚本解释器/init), PT_INTERP
     * ld.so 不算。空 = 未设回落引用者。 */
    char ld_origin[UK_BOOT_GUEST_CAP];
    /* XBIT-FIX33: 直接 preload 条目已载登记 (soname ->
     * guest/host 路径)。宿主 ld.so 实测: 直接条目 soname
     * 满足 prog 与其它条目的 needed (搜索路无此库亦可,
     * 与条目顺序无关); 身份只认 DT_SONAME, 文件名同
     * needed 但 soname 异/无 soname 不满足; preload
     * 传递依赖与兄弟传递依赖不满足直接 needed (广度
     * 序), 故只登记直接条目。版本/符号对账仍对登记
     * provider 真查。 */
    char loaded_soname[64][UK_BOOT_NAME_CAP]; /* XBIT-FIX38 */
    char loaded_guest[64][UK_BOOT_GUEST_CAP];
    char loaded_host[64][UK_BOOT_HOST_CAP];
    int nloaded;
    /* XBIT-FIX34: 已载登记分级 (宿主 ld.so 实测广度序):
     * kind0 直接 preload 条目满足任意层 needed; kind1
     * 搜索找到的 provider (含 preload 传递依赖预收集)
     * 只满足更深层 needed (depth>=1, 兄弟传递已载复用
     * 顺序敏感, 不满足 prog 直接 needed)。etc_early 为
     * env 本体前登记的 /etc 条目, 只在登记 exec 代内
     * 满足, 赋值条目同 soname 时顶替 (赋值优先);
     * exec_gen 在 env->prog 跨 exec 时递增, 上一 exec
     * 已载对象不串到下一 exec。 */
    int loaded_kind[64];
    int loaded_gen[64];
    int loaded_etc[64];
    int exec_gen;
    /* XBIT-FIX35: preload 条目间传递满足顺序面 (宿主
     * ld.so 实测): 先条目直接传递依赖 (引入深度 0)
     * 已载满足后条目直接 needed, 反序不满足, 先条目
     * 深层传递 (引入深度>=1) 正序亦不满足后条目直接
     * needed (广度层序)。loaded_pre 为引入条目序号+1
     * (0=非 preload 闭包引入), loaded_pre_depth 为
     * 引入时消费深度; preload_entry 为当前条目闭包
     * 序号+1 (0=不在条目闭包, prog 直接 needed 不走
     * 此面, fix33/34 守卫维持)。 */
    int loaded_pre[64];
    int loaded_pre_depth[64];
    int preload_entry;
} uk_boot_dep_ctx;

static int uk_boot_read_host(const char *host, uint8_t **out,
                             long *outn) {
    FILE *f = fopen(host, "rb");
    long n;
    *out = NULL; *outn = -1;
    if (!f) return -1;
    fseek(f, 0, SEEK_END); n = ftell(f); fseek(f, 0, SEEK_SET);
    if (n <= 0 || n > (64L << 20)) { fclose(f); return -1; }
    *out = (uint8_t *)malloc((size_t)n);
    if (!*out || fread(*out, 1, (size_t)n, f) != (size_t)n) {
        free(*out); *out = NULL; fclose(f); return -1;
    }
    fclose(f); *outn = n; return 0;
}

/* XBIT-FIX6: needed 在但版本不符旧面假绿 (探针实证: libc
 * VERDEF 改名 UKLIBC_9.9、uksh VERNEED 要 UKLIBC_1.0 仍
 * status=ok), loader 真 exec 报 version not found 必失败。
 * 以下抽 VERNEED 要求与 provider VERDEF 定义逐项对账:
 * provider 有 VERDEF 而缺要求版本 -> needed-version-mismatch;
 * provider 无 VERDEF 时 ld.so 只警告续跑, 不假红; 弱版本
 * 要求 (VER_FLG_WEAK) 缺失不致命, 同 ld.so 口径跳过。
 * XBIT-FIX7: 对账键须名+哈希成对 (ld.so check_for_version
 * 比 vd_hash==vna_hash 且名同); 探针实证单改 vna_hash 或
 * vd_hash 旧面仍 status=ok 假绿, loader 必报 version not
 * found。双侧同改一值成对仍相符, 不按 elf_hash(name)
 * 重算假红。 */
#define UK_BOOT_MAX_VERNEED 64
typedef struct {
    char file[UK_BOOT_NEEDED_CAP];  /* vn_file, XBIT-FIX38/39 */
    char version[UK_BOOT_NAME_CAP]; /* vna_name, XBIT-FIX38 */
    uint32_t hash;     /* vna_hash, 与 vd_hash 成对对账 */
    int weak;          /* vna_flags & VER_FLG_WEAK */
    int other;         /* vna_other, VERSYM 索引对账键 */
} uk_boot_verneed;

/* 动态段公共面: PT_LOAD 表 + PT_DYNAMIC + 动态字符串表定位。
 * 返回 0 并填 dyn/strtab; 无动态段返回 1; 畸形返回 -1。 */
typedef struct {
    struct { uint64_t off, va, fsz; } load[16];
    int nload;
    uint64_t dyn_off, dyn_fsz, stroff, strsz;
    int has_strtab;
} uk_boot_dyn;
static int uk_boot_dyn_open(const uint8_t *b, size_t n,
                            uk_boot_dyn *d) {
    uint64_t phoff = uk_e64(b + 32);
    int phnum = uk_e16(b + 56), i;
    uint64_t strtab = 0, k;
    memset(d, 0, sizeof(*d));
    for (i = 0; i < phnum; i++) {
        const uint8_t *p = b + phoff + (uint64_t)i * 56;
        uint32_t type = uk_e32(p);
        if (type == 1 && d->nload < 16) {
            d->load[d->nload].off = uk_e64(p + 8);
            d->load[d->nload].va = uk_e64(p + 16);
            d->load[d->nload].fsz = uk_e64(p + 32);
            d->nload++;
        } else if (type == 2) {
            d->dyn_off = uk_e64(p + 8); d->dyn_fsz = uk_e64(p + 32);
        }
    }
    if (!d->dyn_fsz) return 1;
    if (d->dyn_off > n || d->dyn_fsz > n - d->dyn_off) return -1;
    for (k = 0; k + 16 <= d->dyn_fsz; k += 16) {
        int64_t tag = (int64_t)uk_e64(b + d->dyn_off + k);
        uint64_t val = uk_e64(b + d->dyn_off + k + 8);
        if (!tag) break;
        if (tag == 5) strtab = val;
        else if (tag == 10) d->strsz = val;
    }
    if (strtab || d->strsz) {
        int j;
        for (j = 0; j < d->nload && !d->has_strtab; j++)
            if (strtab >= d->load[j].va &&
                strtab - d->load[j].va <= d->load[j].fsz &&
                d->strsz <= d->load[j].fsz - (strtab - d->load[j].va)) {
                d->stroff = d->load[j].off + (strtab - d->load[j].va);
                d->has_strtab = d->stroff <= n &&
                                d->strsz <= n - d->stroff && d->strsz;
            }
        if (!d->has_strtab) return -1;
    }
    return 0;
}
/* va+size 须整段落在某 PT_LOAD 文件面内, 回文件偏移。 */
static int uk_boot_va_off(const uk_boot_dyn *d, size_t n,
                          uint64_t va, uint64_t size,
                          uint64_t *off) {
    int j;
    for (j = 0; j < d->nload; j++)
        if (va >= d->load[j].va &&
            va - d->load[j].va <= d->load[j].fsz &&
            size <= d->load[j].fsz - (va - d->load[j].va)) {
            *off = d->load[j].off + (va - d->load[j].va);
            return *off <= n && size <= n - *off ? 0 : -1;
        }
    return -1;
}
/* 动态字符串表内取串: 越界/无 NUL/空/过长返回 -1。 */
static int uk_boot_dyn_str(const uint8_t *b, const uk_boot_dyn *d,
                           uint64_t off, char *out, size_t cap) {
    const char *s;
    if (!d->has_strtab || off >= d->strsz) return -1;
    s = (const char *)b + d->stroff + off;
    if (!memchr(s, 0, (size_t)(d->strsz - off)) || !*s ||
        strlen(s) >= cap)
        return -1;
    snprintf(out, cap, "%s", s);
    return 0;
}

/* XBIT-FIX33: 抽 DT_SONAME (无/畸形回 -1, 不冒充)。 */
static int uk_boot_elf_soname(const uint8_t *b, size_t n,
                              char *out, size_t cap) {
    uk_boot_dyn d;
    uint64_t k;
    int64_t off = -1;
    if (uk_boot_dyn_open(b, n, &d)) return -1;
    for (k = 0; k + 16 <= d.dyn_fsz; k += 16) {
        int64_t tag = (int64_t)uk_e64(b + d.dyn_off + k);
        if (!tag) break;
        if (tag == 14) off = (int64_t)uk_e64(b + d.dyn_off + k + 8);
    }
    if (off < 0) return -1;
    return uk_boot_dyn_str(b, &d, (uint64_t)off, out, cap);
}

/* XBIT-FIX34: 已载 soname 登记 (同 soname 先到为准;
 * etc_early 登记被后续非 etc 登记顶替, 赋值优先于
 * /etc 且 prog exec 面按 prog 解析面刷新)。 */
static void uk_boot_loaded_register(uk_boot_dep_ctx *cx,
                                    const char *soname,
                                    const char *guest,
                                    const char *host,
                                    int kind, int etc_early,
                                    int pre, int pre_depth) {
    int k;
    if (!soname[0] || strchr(soname, '/')) return;
    for (k = 0; k < cx->nloaded; k++) {
        if (strcmp(cx->loaded_soname[k], soname)) continue;
        /* 直接 preload 登记顶替 etc_early 与搜索登记
         * (kind1->kind0 升级, provider 以 preload 为准)。 */
        if ((cx->loaded_etc[k] && !etc_early) ||
            (cx->loaded_kind[k] == 1 && kind == 0) ||
            (cx->loaded_kind[k] == 1 && kind == 1 &&
             cx->loaded_gen[k] != cx->exec_gen)) {
            snprintf(cx->loaded_guest[k],
                     sizeof(cx->loaded_guest[0]), "%s", guest);
            snprintf(cx->loaded_host[k],
                     sizeof(cx->loaded_host[0]), "%s", host);
            cx->loaded_kind[k] = kind;
            cx->loaded_gen[k] = cx->exec_gen;
            cx->loaded_etc[k] = etc_early;
            /* XBIT-FIX35: 顶替/刷新同步引入条目面;
             * 同面重复登记不顶替, 先到引入序保留。 */
            cx->loaded_pre[k] = pre;
            cx->loaded_pre_depth[k] = pre_depth;
        }
        return;
    }
    if (cx->nloaded >= 64) return;
    k = cx->nloaded++;
    snprintf(cx->loaded_soname[k], sizeof(cx->loaded_soname[0]),
             "%s", soname);
    snprintf(cx->loaded_guest[k], sizeof(cx->loaded_guest[0]),
             "%s", guest);
    snprintf(cx->loaded_host[k], sizeof(cx->loaded_host[0]),
             "%s", host);
    cx->loaded_kind[k] = kind;
    cx->loaded_gen[k] = cx->exec_gen;
    cx->loaded_etc[k] = etc_early;
    cx->loaded_pre[k] = pre;
    cx->loaded_pre_depth[k] = pre_depth;
}

/* 从已过 uk_elf_info_parse 的 ELF 抽 DT_NEEDED/RPATH/RUNPATH
 * 与 VERNEED 版本要求。动态字符串/版本链畸形返回 -1
 * (不冒充无依赖/无版本要求)。 */
static int uk_boot_elf_deps(const uint8_t *b, size_t n,
                            char needed[][UK_BOOT_NEEDED_CAP], int max_needed,
                            char *rpath, size_t rpathcap,
                            char *runpath, size_t runpathcap,
                            uk_boot_verneed *vneed, int max_vneed,
                            int *nvneed) {
    uk_boot_dyn d;
    int i, nneed = 0, rc;
    uint64_t need_off[UK_BOOT_MAX_NEEDED], k;
    uint64_t verneed_va = 0, verneed_num = 0;
    int64_t rpath_off = -1, runpath_off = -1;
    rpath[0] = 0; runpath[0] = 0; *nvneed = 0;
    rc = uk_boot_dyn_open(b, n, &d);
    if (rc > 0) return 0;
    if (rc < 0) return -1;
    for (k = 0; k + 16 <= d.dyn_fsz; k += 16) {
        int64_t tag = (int64_t)uk_e64(b + d.dyn_off + k);
        uint64_t val = uk_e64(b + d.dyn_off + k + 8);
        if (!tag) break;
        if (tag == 1) {
            if (nneed >= max_needed) return -1;
            need_off[nneed++] = val;
        } else if (tag == 15) rpath_off = (int64_t)val;
        else if (tag == 29) runpath_off = (int64_t)val;
        else if (tag == (int64_t)0x6ffffffeULL) verneed_va = val;
        else if (tag == (int64_t)0x6fffffffULL) verneed_num = val;
    }
    if (!nneed && rpath_off < 0 && runpath_off < 0 && !verneed_va)
        return 0;
    if (!d.has_strtab) return -1;
    for (i = 0; i < nneed; i++)
        if (uk_boot_dyn_str(b, &d, need_off[i], needed[i],
                            UK_BOOT_NEEDED_CAP))
            return -1;
    { int64_t offs[2] = { rpath_off, runpath_off };
      char *dsts[2] = { rpath, runpath };
      size_t caps[2] = { rpathcap, runpathcap };
      int t;
      for (t = 0; t < 2; t++) {
          const char *s;
          if (offs[t] < 0) continue;
          if ((uint64_t)offs[t] >= d.strsz) return -1;
          s = (const char *)b + d.stroff + offs[t];
          if (!memchr(s, 0, (size_t)(d.strsz - (uint64_t)offs[t])) ||
              strlen(s) >= caps[t])
              return -1;
          snprintf(dsts[t], caps[t], "%s", s);
      } }
    if (verneed_va) {
        uint64_t off, seen_files = 0;
        if (!verneed_num || verneed_num > UK_BOOT_MAX_VERNEED ||
            uk_boot_va_off(&d, n, verneed_va, 16, &off))
            return -1;
        for (;;) {
            uint16_t vn_version = uk_e16(b + off);
            uint16_t vn_cnt = uk_e16(b + off + 2);
            uint32_t vn_file = uk_e32(b + off + 4);
            uint32_t vn_aux = uk_e32(b + off + 8);
            uint32_t vn_next = uk_e32(b + off + 12);
            char file[UK_BOOT_NEEDED_CAP]; /* XBIT-FIX38/39 */
            uint64_t aoff;
            int aux_seen = 0;
            if (vn_version != 1 || !vn_cnt || !vn_aux ||
                uk_boot_dyn_str(b, &d, vn_file, file, sizeof(file)) ||
                vn_aux > n - off || vn_aux < 16)
                return -1;
            aoff = off + vn_aux;
            for (;;) {
                uint16_t vna_flags, vna_other;
                uint32_t vna_name, vna_next;
                if (aoff > n || 16 > n - aoff) return -1;
                vna_flags = uk_e16(b + aoff + 4);
                vna_other = uk_e16(b + aoff + 6);
                vna_name = uk_e32(b + aoff + 8);
                vna_next = uk_e32(b + aoff + 12);
                if (vna_other < 2 || *nvneed >= max_vneed ||
                    uk_boot_dyn_str(b, &d, vna_name,
                                    vneed[*nvneed].version,
                                    UK_BOOT_NAME_CAP))
                    return -1;
                snprintf(vneed[*nvneed].file, UK_BOOT_NEEDED_CAP,
                         "%s", file);
                vneed[*nvneed].hash = uk_e32(b + aoff);
                vneed[*nvneed].weak = !!(vna_flags & 2);
                vneed[*nvneed].other = vna_other;
                (*nvneed)++;
                aux_seen++;
                if (!vna_next) break;
                if (vna_next < 16 || vna_next > n - aoff)
                    return -1;
                aoff += vna_next;
                if (aux_seen > UK_BOOT_MAX_VERNEED) return -1;
            }
            if (aux_seen != vn_cnt) return -1;
            seen_files++;
            if (!vn_next) break;
            if (vn_next < 16 || vn_next > n - off ||
                seen_files >= verneed_num)
                return -1;
            off += vn_next;
        }
        if (seen_files != verneed_num) return -1;
    } else if (verneed_num) return -1;
    return nneed;
}

/* provider 的 VERDEF 版本名+哈希表 (跳 vd_ndx<=1 的 base
 * 定义)。无 VERDEF: *has_verdef=0 回 0 (ld.so 警告续跑
 * 口径); 链畸形回 -1; 否则回版本个数。 */
static int uk_boot_elf_verdefs(const uint8_t *b, size_t n,
                               char names[][UK_BOOT_NAME_CAP],
                               uint32_t *hashes, int *ndxs,
                               int max_names, int *has_verdef) {
    uk_boot_dyn d;
    uint64_t verdef_va = 0, verdef_num = 0, k, off, seen = 0;
    int rc, cnt = 0;
    *has_verdef = 0;
    rc = uk_boot_dyn_open(b, n, &d);
    if (rc > 0) return 0;
    if (rc < 0) return -1;
    for (k = 0; k + 16 <= d.dyn_fsz; k += 16) {
        int64_t tag = (int64_t)uk_e64(b + d.dyn_off + k);
        uint64_t val = uk_e64(b + d.dyn_off + k + 8);
        if (!tag) break;
        if (tag == (int64_t)0x6ffffffcULL) verdef_va = val;
        else if (tag == (int64_t)0x6ffffffdULL) verdef_num = val;
    }
    if (!verdef_va) return verdef_num ? -1 : 0;
    *has_verdef = 1;
    if (!verdef_num || verdef_num > UK_BOOT_MAX_VERNEED ||
        uk_boot_va_off(&d, n, verdef_va, 20, &off))
        return -1;
    for (;;) {
        uint16_t vd_version = uk_e16(b + off);
        uint16_t vd_ndx = uk_e16(b + off + 4);
        uint16_t vd_cnt = uk_e16(b + off + 6);
        uint32_t vd_aux = uk_e32(b + off + 12);
        uint32_t vd_next = uk_e32(b + off + 16);
        uint64_t aoff;
        int aux_seen = 0;
        if (vd_version != 1 || !vd_cnt || !vd_aux ||
            vd_aux > n - off || vd_aux < 20)
            return -1;
        aoff = off + vd_aux;
        for (;;) {
            uint32_t vda_name, vda_next;
            char name[UK_BOOT_NAME_CAP]; /* XBIT-FIX38 */
            if (aoff > n || 8 > n - aoff) return -1;
            vda_name = uk_e32(b + aoff);
            vda_next = uk_e32(b + aoff + 4);
            if (uk_boot_dyn_str(b, &d, vda_name, name, sizeof(name)))
                return -1;
            if (!aux_seen && vd_ndx > 1) {
                if (cnt >= max_names) return -1;
                snprintf(names[cnt], UK_BOOT_NAME_CAP, "%s", name);
                hashes[cnt] = uk_e32(b + off + 8);
                if (ndxs) ndxs[cnt] = vd_ndx;
                cnt++;
            }
            aux_seen++;
            if (!vda_next) break;
            if (vda_next < 8 || vda_next > n - aoff) return -1;
            aoff += vda_next;
            if (aux_seen > UK_BOOT_MAX_VERNEED) return -1;
        }
        if (aux_seen != vd_cnt) return -1;
        seen++;
        if (!vd_next) break;
        if (vd_next < 20 || vd_next > n - off ||
            seen >= verdef_num)
            return -1;
        off += vd_next;
    }
    if (seen != verdef_num) return -1;
    return cnt;
}

/* dynsym/VERSYM 表定位 (XBIT-FIX8 抽出供 FIX9 绑定共用):
 * 计数 DT_HASH nchain 优先, 否则 GNU hash 桶链推导 (桶全空
 * 时计数=symoffset)。回 0 填表 (has_versym 标 VERSYM 在否);
 * 回 1 无动态段/无 symtab; 表越界/计数不可推导回 -1。 */
typedef struct {
    uk_boot_dyn d;
    uint64_t sym_off, ver_off, count;
    int has_versym;
} uk_boot_symtab;
static int uk_boot_symtab_open(const uint8_t *b, size_t n,
                               uk_boot_symtab *st) {
    uint64_t versym_va = 0, symtab_va = 0, hash_va = 0;
    uint64_t gnu_va = 0, syment = 24, k;
    int rc;
    memset(st, 0, sizeof(*st));
    rc = uk_boot_dyn_open(b, n, &st->d);
    if (rc > 0) return 1;
    if (rc < 0) return -1;
    for (k = 0; k + 16 <= st->d.dyn_fsz; k += 16) {
        int64_t tag = (int64_t)uk_e64(b + st->d.dyn_off + k);
        uint64_t val = uk_e64(b + st->d.dyn_off + k + 8);
        if (!tag) break;
        if (tag == (int64_t)0x6ffffff0ULL) versym_va = val;
        else if (tag == 6) symtab_va = val;
        else if (tag == 4) hash_va = val;
        else if (tag == (int64_t)0x6ffffef5ULL) gnu_va = val;
        else if (tag == 11) syment = val;
    }
    st->has_versym = !!versym_va;
    if (!symtab_va) return st->has_versym ? -1 : 1;
    if (syment != 24) return st->has_versym ? -1 : -2;
    if (hash_va) {
        uint64_t hoff;
        if (uk_boot_va_off(&st->d, n, hash_va, 8, &hoff))
            return st->has_versym ? -1 : -2;
        st->count = uk_e32(b + hoff + 4); /* nchain */
    } else if (gnu_va) {
        uint64_t goff, buckets_off, chain_off;
        uint32_t nbuckets, symoffset, bloom, maxb = 0, j;
        if (uk_boot_va_off(&st->d, n, gnu_va, 16, &goff))
            return st->has_versym ? -1 : -2;
        nbuckets = uk_e32(b + goff);
        symoffset = uk_e32(b + goff + 4);
        bloom = uk_e32(b + goff + 8);
        if (!nbuckets || nbuckets > (1u << 20) ||
            bloom > (1u << 20))
            return st->has_versym ? -1 : -2;
        buckets_off = goff + 16 + (uint64_t)bloom * 8;
        if (buckets_off > n ||
            (uint64_t)nbuckets * 4 > n - buckets_off)
            return st->has_versym ? -1 : -2;
        for (j = 0; j < nbuckets; j++) {
            uint32_t v = uk_e32(b + buckets_off + (uint64_t)j * 4);
            if (v > maxb) maxb = v;
        }
        if (!maxb) {
            st->count = symoffset;
        } else {
            uint64_t idx = maxb;
            chain_off = buckets_off + (uint64_t)nbuckets * 4;
            if (maxb < symoffset) return st->has_versym ? -1 : -2;
            for (;;) {
                uint64_t coff = chain_off +
                    (idx - symoffset) * 4;
                if (coff > n || 4 > n - coff ||
                    idx > (1u << 20))
                    return st->has_versym ? -1 : -2;
                idx++;
                if (uk_e32(b + coff) & 1) break;
            }
            st->count = idx;
        }
    } else return st->has_versym ? -1 : -2;
    if (!st->count || st->count > (1u << 20) ||
        uk_boot_va_off(&st->d, n, symtab_va, st->count * 24,
                       &st->sym_off))
        return st->has_versym ? -1 : -2;
    if (st->has_versym &&
        uk_boot_va_off(&st->d, n, versym_va, st->count * 2,
                       &st->ver_off))
        return st->has_versym ? -1 : -2;
    return 0;
}

/* XBIT-FIX14: 消费侧 LOCAL 未定义符号不假绿。fix13 后
 * 消费侧仍不一致: uksh _exit 改 STB_LOCAL 未定义时, 版本化
 * 面 (fix9) 只查 provider 导出存在即 ok, 未版本化面
 * (fix11) 直接跳过 LOCAL; 宿主 ld.so 实测 LOCAL 未定义
 * 不做跨对象查找, 加载后调用跳 0 段错误 (版本化/未版本化
 * 同形)。口径: 闭包任一对象 (init/interp/needed, 同
 * check_needed 调用面) 具名 LOCAL 未定义 (bind=0 且
 * shndx=0) 即 needed-symbol-missing 点名符号与对象, 与
 * 导出存在无关; 已定义 LOCAL、弱未定义、空名 (索引 0)
 * 不假红; 无 symtab/表畸形维持既有面不冒充。
 * XBIT-FIX15: 非默认可见性 (st_other&3: internal/hidden/
 * protected) 非弱未定义同形——宿主 ld.so 实测不做跨对象
 * 查找调用跳 0 (vis=4 即 &3=0 正常绑定), 旧面版本化/
 * 未版本化均只查导出存在假绿, provider 内还误报版本
 * 不符; 弱隐藏未定义 (地址判空面) 不假红。 */
static int uk_boot_check_local_undef(uk_boot_info *bi,
                                     const char *guest_obj,
                                     const uint8_t *b, size_t n,
                                     char *err, size_t errcap) {
    uk_boot_symtab st;
    uint64_t si;
    if (uk_boot_symtab_open(b, n, &st)) return 0;
    for (si = 1; si < st.count; si++) {
        const uint8_t *sym = b + st.sym_off + si * 24;
        char name[UK_BOOT_NAME_CAP]; /* XBIT-FIX38 */
        if (uk_e16(sym + 6) || (sym[4] >> 4) == 2 ||
            ((sym[4] >> 4) && !(sym[5] & 3)))
            continue;
        if (uk_boot_dyn_str(b, &st.d, uk_e32(sym), name,
                            sizeof(name)) || !name[0])
            continue; /* 超长/空名登记跳过, 不假红 */
        uk_boot_set_code(bi, "needed-symbol-missing");
        snprintf(err, errcap,
                 "rootfs-boot: local/hidden undefined symbol "
                 "%s in %s cannot bind across objects in rootfs",
                 name, guest_obj);
        return -1;
    }
    return 0;
}

/* XBIT-FIX8: VERSYM 符号级版本索引对账。探针实证旧面双假绿:
 * uksh 未定义符号 versym 索引改 99 (VERNEED 无 vna_other=99)、
 * libc 已定义符号 versym 全改 99 (VERDEF 无 vd_ndx=99), 旧面
 * 均 status=ok, loader 按索引查版本必失败。口径: 未定义符号
 * 索引 >=2 须命中本对象某 vna_other, 已定义符号索引 >=2 须
 * 命中本对象某 vd_ndx; 0/1 (未版本化/全局) 与 hidden 位
 * 0x8000 (非默认版本) 不假红。表畸形响亮 needed-not-elf,
 * 不冒充无 VERSYM。 */
static int uk_boot_check_versym(uk_boot_info *bi,
                                const char *guest_obj,
                                const uint8_t *b, size_t n,
                                const uk_boot_verneed *vneed,
                                int nvneed, char *err,
                                size_t errcap) {
    uk_boot_symtab st;
    int rc, i;
    rc = uk_boot_symtab_open(b, n, &st);
    if (rc > 0 || rc == -2 || (rc == 0 && !st.has_versym)) return 0;
    if (rc < 0) goto malformed;
    { char defs[UK_BOOT_MAX_VERNEED][UK_BOOT_NAME_CAP]; /* XBIT-FIX38 */
      uint32_t defhash[UK_BOOT_MAX_VERNEED];
      int defndx[UK_BOOT_MAX_VERNEED], has_verdef = 0, ndefs;
      uint64_t si;
      ndefs = uk_boot_elf_verdefs(b, n, defs, defhash, defndx,
                                  UK_BOOT_MAX_VERNEED,
                                  &has_verdef);
      if (ndefs < 0) goto malformed;
      for (si = 1; si < st.count; si++) {
          const uint8_t *sym = b + st.sym_off + si * 24;
          uint16_t shndx = uk_e16(sym + 6);
          int ver = uk_e16(b + st.ver_off + si * 2) & 0x7fff;
          int ok = 0;
          if (ver < 2) continue;
          if (!shndx) {
              for (i = 0; i < nvneed; i++)
                  if (vneed[i].other == ver) ok = 1;
          } else if (has_verdef) {
              for (i = 0; i < ndefs; i++)
                  if (defndx[i] == ver) ok = 1;
          }
          if (!ok) {
              char name[UK_BOOT_NAME_CAP] = "?"; /* XBIT-FIX38 */
              uk_boot_dyn_str(b, &st.d, uk_e32(sym), name,
                              sizeof(name));
              uk_boot_set_code(bi, "needed-version-mismatch");
              snprintf(err, errcap,
                       "rootfs-boot: symbol %s of %s has "
                       "VERSYM version index %d with no "
                       "matching %s in rootfs", name,
                       guest_obj, ver,
                       shndx ? "VERDEF" : "VERNEED");
              return -1;
          }
      } }
    return 0;
malformed:
    uk_boot_set_code(bi, "needed-not-elf");
    snprintf(err, errcap,
             "rootfs-boot: %s malformed VERSYM/symbol table "
             "in rootfs", guest_obj);
    return -1;
}

/* XBIT-FIX9: 版本化未定义符号与 provider 导出逐个绑定。
 * 探针实证旧面假绿: libc 导出 _exit 改名 _exiX, 版本面全
 * 相符仍 status=ok, loader 真 exec 必报 undefined symbol。
 * 口径 (同 ld.so 版本化查找): 非弱未定义符号 versym>=2 且
 * VERNEED 文件即本 provider、版本要求非弱时, provider 须有
 * 同名已定义导出 (隐藏/内部可见性不算), 且导出版本名与
 * 要求相符; 导出无版本信息 (versym<2 或 provider 无
 * VERSYM) 警告续跑不假红, hidden 位非默认版显式版本引用
 * 可绑。缺导出 needed-symbol-missing, 版本不符
 * needed-version-mismatch, 均点名符号/版本/provider。
 * provider 无 VERDEF 时调用方不进本面 (警告续跑旧口径)。 */
static int uk_boot_check_symbol_bind(
        uk_boot_info *bi, const char *guest_obj,
        const uint8_t *b, size_t n,
        const uk_boot_verneed *vneed, int nvneed,
        const char *needed_name, const char *cand,
        const uint8_t *pb, size_t pn,
        char defs[][UK_BOOT_NAME_CAP], const int *defndx, int ndefs,
        char *err, size_t errcap) {
    uk_boot_symtab gst, pst;
    uint64_t si, pi;
    int rc;
    rc = uk_boot_symtab_open(b, n, &gst);
    if (rc > 0 || rc == -2 || (rc == 0 && !gst.has_versym)) return 0;
    if (rc < 0) goto malformed;
    rc = uk_boot_symtab_open(pb, pn, &pst);
    if (rc < 0) goto malformed;
    for (si = 1; si < gst.count; si++) {
        const uint8_t *sym = b + gst.sym_off + si * 24;
        int ver = uk_e16(b + gst.ver_off + si * 2) & 0x7fff;
        int bind = sym[4] >> 4, v, found = 0, ver_ok = 0;
        char name[UK_BOOT_NAME_CAP];
        const uk_boot_verneed *vn = NULL;
        if (ver < 2 || uk_e16(sym + 6) || bind == 2)
            continue; /* 已定义/弱未定义不绑 */
        for (v = 0; v < nvneed; v++)
            if (vneed[v].other == ver && !vneed[v].weak &&
                !strcmp(vneed[v].file, needed_name))
                vn = &vneed[v];
        if (!vn) continue;
        if (uk_boot_dyn_str(b, &gst.d, uk_e32(sym), name,
                            sizeof(name)))
            continue; /* 超长名登记跳过, 不假红 */
        if (rc == 0)
            for (pi = 1; pi < pst.count; pi++) {
                const uint8_t *psym = pb + pst.sym_off + pi * 24;
                char pname[UK_BOOT_NAME_CAP];
                int pver, t;
                /* XBIT-FIX13: LOCAL 等非全局 bind 已定义符号
                 * 不出对象, 不算导出 (GLOBAL/WEAK/GNU_UNIQUE
                 * 才绑); 旧面版本化引用绑 LOCAL 假绿。 */
                if (!uk_e16(psym + 6) ||
                    (psym[5] & 3) == 1 || (psym[5] & 3) == 2 ||
                    ((psym[4] >> 4) != 1 && (psym[4] >> 4) != 2 &&
                     (psym[4] >> 4) != 10))
                    continue;
                if (uk_boot_dyn_str(pb, &pst.d, uk_e32(psym),
                                    pname, sizeof(pname)) ||
                    strcmp(pname, name))
                    continue;
                found = 1;
                if (!pst.has_versym) { ver_ok = 1; break; }
                pver = uk_e16(pb + pst.ver_off + pi * 2) & 0x7fff;
                if (pver < 2) { ver_ok = 1; break; }
                for (t = 0; t < ndefs; t++)
                    if (defndx[t] == pver &&
                        !strcmp(defs[t], vn->version))
                        ver_ok = 1;
                if (ver_ok) break;
            }
        if (!found) {
            uk_boot_set_code(bi, "needed-symbol-missing");
            snprintf(err, errcap,
                     "rootfs-boot: symbol %s version %s "
                     "required by %s not exported by "
                     "DT_NEEDED %s (%s) in rootfs", name,
                     vn->version, guest_obj, needed_name, cand);
            return -1;
        }
        if (!ver_ok) {
            uk_boot_set_code(bi, "needed-version-mismatch");
            snprintf(err, errcap,
                     "rootfs-boot: symbol %s exported by "
                     "DT_NEEDED %s (%s) has no version %s "
                     "required by %s in rootfs", name,
                     needed_name, cand, vn->version, guest_obj);
            return -1;
        }
    }
    return 0;
malformed:
    uk_boot_set_code(bi, "needed-not-elf");
    snprintf(err, errcap,
             "rootfs-boot: %s malformed VERSYM/symbol table "
             "in rootfs", guest_obj);
    return -1;
}

/* XBIT-FIX11: 未版本化未定义符号闭包绑定。探针实证旧面
 * 假绿: uksh _exit versym 改 0 且 libc 导出改名、或引用名
 * 改为作用域内不存在的名字, 旧面均 status=ok (fix9 只绑
 * versym>=2), loader 真 exec 必报 undefined symbol。
 * 口径 (同 ld.so 全局作用域): init+interp+DT_NEEDED 闭包
 * 每个对象登记作用域, 非弱 (bind!=WEAK/LOCAL) 未版本化
 * (versym<2 或无 VERSYM) 未定义符号登记待绑 (版本化面
 * 仍 fix6/9, 含弱版本要求/provider 无 VERDEF 警告续跑
 * 既有口径不收紧); 校验末收集作用域全部已定义非隐藏可见性
 * 导出 (XBIT-FIX12: hidden 版本位 0x8000 非默认版导出
 * 不入集, 未版本化引用只绑默认版/无版本导出, 显式版本
 * 引用绑 hidden 版仍 fix9 口径), 任一未定义无导出即
 * needed-symbol-missing 点名符号/引用者。登记超限
 * (1024) 或导出超限整面跳过不假红; 超长名跳过登记。 */
static void uk_boot_scope_collect(uk_boot_dep_ctx *cx,
                                  const char *guest_obj,
                                  const uint8_t *b, size_t n) {
    uk_boot_symtab st;
    uint64_t si;
    int i, seen = 0;
    for (i = 0; i < cx->nscope; i++)
        if (!strcmp(cx->scope[i], guest_obj)) seen = 1;
    if (!seen) {
        if (cx->nscope >= UK_BOOT_MAX_VISITED ||
            strlen(guest_obj) >= sizeof(cx->scope[0])) {
            cx->undef_overflow = 1;
            return;
        }
        snprintf(cx->scope[cx->nscope++], sizeof(cx->scope[0]),
                 "%s", guest_obj);
    }
    if (uk_boot_symtab_open(b, n, &st)) return;
    for (si = 1; si < st.count; si++) {
        const uint8_t *sym = b + st.sym_off + si * 24;
        int bind = sym[4] >> 4, dup = 0;
        char name[UK_BOOT_NAME_CAP]; /* XBIT-FIX38 */
        if (uk_e16(sym + 6) || bind == 0 || bind == 2)
            continue; /* 已定义/局部/弱未定义不绑 */
        if (st.has_versym &&
            (uk_e16(b + st.ver_off + si * 2) & 0x7fff) >= 2)
            continue; /* 版本化面 fix6/9 口径不收紧 */
        if (uk_boot_dyn_str(b, &st.d, uk_e32(sym), name,
                            sizeof(name)) || !name[0])
            continue; /* 超长名登记跳过, 不假红 */
        for (i = 0; i < cx->nundef; i++)
            if (!strcmp(cx->undef_cons[i], guest_obj) &&
                !strcmp(cx->undef_name[i], name))
                dup = 1;
        if (dup) continue;
        if (cx->nundef >= 1024 ||
            strlen(guest_obj) >= sizeof(cx->undef_cons[0])) {
            cx->undef_overflow = 1;
            return;
        }
        snprintf(cx->undef_cons[cx->nundef],
                 sizeof(cx->undef_cons[0]), "%s", guest_obj);
        snprintf(cx->undef_name[cx->nundef],
                 sizeof(cx->undef_name[0]), "%s", name);
        cx->nundef++;
    }
}

static int uk_boot_str_cmp(const void *a, const void *b) {
    return strcmp(*(char *const *)a, *(char *const *)b);
}

static int uk_boot_check_undef_scope(uk_boot_info *bi,
                                     uk_boot_dep_ctx *cx,
                                     char *err, size_t errcap) {
    char **exports = NULL;
    size_t nex = 0, cap = 0;
    int i, rc = 0;
    if (cx->undef_overflow || !cx->nundef) return 0;
    for (i = 0; i < cx->nscope && !rc; i++) {
        char host[UK_BOOT_HOST_CAP];
        uint8_t *b = NULL;
        long n = -1;
        uk_boot_symtab st;
        uint64_t si;
        if (uk_boot_guest_resolve(bi->rootfs, cx->scope[i],
                                  host, sizeof(host)) ||
            uk_boot_read_host(host, &b, &n))
            continue; /* 已验对象读不回不假红 */
        if (!uk_boot_symtab_open(b, (size_t)n, &st))
            for (si = 1; si < st.count; si++) {
                const uint8_t *sym = b + st.sym_off + si * 24;
                char name[UK_BOOT_NAME_CAP]; /* XBIT-FIX38 */
                /* XBIT-FIX13: LOCAL 等非全局 bind 已定义符号
                 * 不入作用域导出集 (GLOBAL/WEAK/GNU_UNIQUE
                 * 才绑, 同版本化面)。 */
                if (!uk_e16(sym + 6) ||
                    (sym[5] & 3) == 1 || (sym[5] & 3) == 2 ||
                    ((sym[4] >> 4) != 1 && (sym[4] >> 4) != 2 &&
                     (sym[4] >> 4) != 10))
                    continue;
                /* XBIT-FIX12: hidden 版本位为非默认版本,
                 * 未版本化查找不绑 (ld.so 口径); 显式版本
                 * 引用由 fix9 面绑, 不经本导出集。 */
                if (st.has_versym &&
                    (uk_e16(b + st.ver_off + si * 2) & 0x8000))
                    continue;
                if (uk_boot_dyn_str(b, &st.d, uk_e32(sym),
                                    name, sizeof(name)) ||
                    !name[0])
                    continue;
                if (nex >= 262144) { rc = 1; break; }
                if (nex == cap) {
                    char **ne;
                    cap = cap ? cap * 2 : 4096;
                    ne = (char **)realloc(exports,
                                          cap * sizeof(char *));
                    if (!ne) { rc = 1; break; }
                    exports = ne;
                }
                exports[nex] = strdup(name);
                if (!exports[nex]) { rc = 1; break; }
                nex++;
            }
        free(b);
    }
    if (!rc && nex)
        qsort(exports, nex, sizeof(char *), uk_boot_str_cmp);
    for (i = 0; !rc && i < cx->nundef; i++) {
        char *key = cx->undef_name[i];
        if (!nex || !bsearch(&key, exports, nex,
                             sizeof(char *), uk_boot_str_cmp)) {
            uk_boot_set_code(bi, "needed-symbol-missing");
            snprintf(err, errcap,
                     "rootfs-boot: symbol %s required by %s "
                     "not exported by any object in the "
                     "DT_NEEDED closure in rootfs",
                     cx->undef_name[i], cx->undef_cons[i]);
            rc = -1;
        }
    }
    while (nex) free(exports[--nex]);
    free(exports);
    return rc < 0 ? -1 : 0; /* 超限/OOM 整面跳过不假红 */
}

/* XBIT-FIX8: $ORIGIN 须按真实文件目录展开 (ld.so realpath
 * 口径)。探针实证旧面双假: /bin/uksh 链接到 /opt/real/uksh、
 * RUNPATH=$ORIGIN、libc 只在 /opt/real 时旧面按链接目录 /bin
 * 找报 needed-missing 假红; libc 只在 /bin 时反之假绿。
 * guest_resolve 逐分量跟随链接得宿主真路径, 剥 rootfs 前缀
 * 并按公有面解码分量回 guest 目录; 解析失败回落文本目录。 */
static void uk_boot_guest_origin(uk_boot_info *bi,
                                 const char *guest_obj,
                                 char *origin, size_t cap) {
    char host[UK_BOOT_HOST_CAP], guest[UK_BOOT_GUEST_CAP];
    const char *slash = strrchr(guest_obj, '/');
    size_t rl = strlen(bi->rootfs);
    snprintf(origin, cap, "%.*s",
             slash && slash != guest_obj
                 ? (int)(slash - guest_obj) : 1, guest_obj);
    while (rl > 1 && bi->rootfs[rl - 1] == '/') rl--;
    if (uk_boot_guest_resolve(bi->rootfs, guest_obj, host,
                              sizeof(host)) ||
        strncmp(host, bi->rootfs, rl) || host[rl] != '/')
        return;
    { const char *rel = host + rl; /* /comp/comp... */
      size_t o = 0;
      int public_face = uk_host_public(bi->rootfs);
      while (*rel) {
          char comp[256], dec[256];
          const char *e = strchr(rel + 1, '/');
          size_t cl = e ? (size_t)(e - rel - 1)
                        : strlen(rel + 1);
          if (!cl || cl >= sizeof(comp)) return;
          memcpy(comp, rel + 1, cl); comp[cl] = 0;
          if (public_face)
              uk_name_decode_comp(comp, dec, sizeof(dec));
          else
              snprintf(dec, sizeof(dec), "%s", comp);
          if (o + 1 + strlen(dec) >= sizeof(guest)) return;
          guest[o++] = '/';
          memcpy(guest + o, dec, strlen(dec));
          o += strlen(dec);
          rel = e ? e : rel + 1 + cl;
      }
      guest[o] = 0;
      slash = strrchr(guest, '/');
      if (slash && slash != guest)
          snprintf(origin, cap, "%.*s",
                   (int)(slash - guest), guest);
      else
          snprintf(origin, cap, "/"); }
}

/* /etc/ld.so.conf + ld.so.conf.d/*.conf 的 guest 目录表
 * (ld.so.cache 的来源面; cache 本体二进制 XBIT-FIX10 起
 * 另行解析)。缺失/坏行跳过不冒充。 */
static void uk_boot_ldconf_one(uk_boot_info *bi, uk_boot_dep_ctx *cx,
                               const char *guest_file, int depth);
/* XBIT-FIX21: include basename glob (* ? [..] [!..],
 * 宿主 ldconfig 实测 include *.foo/指定文件/相对 pattern
 * 真生效; 旧面只扫 *.conf 致 *.foo 假红、指定文件时
 * 同目录其余 .conf 全拉入假绿)。 */
static int uk_boot_glob_match(const char *pat, const char *str) {
    while (*pat) {
        if (*pat == '*') {
            while (*pat == '*') pat++;
            if (!*pat) return 1;
            for (; *str; str++)
                if (uk_boot_glob_match(pat, str)) return 1;
            return uk_boot_glob_match(pat, str);
        }
        if (!*str) return 0;
        if (*pat == '?') { pat++; str++; continue; }
        if (*pat == '[') {
            const char *q = pat + 1; int neg = 0, hit = 0;
            if (*q == '!' || *q == '^') { neg = 1; q++; }
            if (*q == ']') { if (*str == ']') hit = 1; q++; }
            while (*q && *q != ']') {
                if (q[1] == '-' && q[2] && q[2] != ']') {
                    if (*str >= q[0] && *str <= q[2]) hit = 1;
                    q += 3;
                } else {
                    if (*str == *q) hit = 1;
                    q++;
                }
            }
            if (!*q) { /* 未闭合 [ 按字面 */
                if (*str != '[') return 0;
                pat++; str++; continue;
            }
            if (hit == neg) return 0;
            pat = q + 1; str++; continue;
        }
        if (*pat != *str) return 0;
        pat++; str++;
    }
    return !*str;
}

/* XBIT-FIX22: include 目录分量 glob (宿主 ldconfig 实测
 * include 目录分量星号形真生效; 旧面只对 basename
 * 做 glob, 目录分量含通配符时整目录
 * resolve 失败假红)。逐分量展开, * 不跨 /, dotfile
 * 只被显式 . 开头 pattern 命中 (POSIX glob 口径, 旧面
 * *.conf 误拉 .hidden.conf 假绿)。命中全路径排序、
 * 封顶 128, 同 fix21。 */
static void uk_boot_ldconf_glob(uk_boot_info *bi,
                                uk_boot_dep_ctx *cx,
                                const char *dir, const char *rest,
                                char (*hits)[UK_BOOT_GUEST_CAP], int *nhits,
                                int comp_depth) {
    char comp[256];
    const char *slash, *next;
    size_t cl;
    if (comp_depth > 16 || *nhits >= 128) return;
    if (!*rest) {
        snprintf(hits[(*nhits)++], UK_BOOT_GUEST_CAP, "%s", dir);
        return;
    }
    slash = strchr(rest, '/');
    cl = slash ? (size_t)(slash - rest) : strlen(rest);
    next = slash ? slash + 1 : rest + cl;
    if (!cl || cl >= sizeof(comp)) return;
    memcpy(comp, rest, cl); comp[cl] = 0;
    if (!strcmp(comp, ".")) {
        uk_boot_ldconf_glob(bi, cx, dir, next, hits, nhits,
                            comp_depth + 1);
        return;
    }
    if (!strpbrk(comp, "*?[")) {
        char joined[UK_BOOT_GUEST_CAP], host[UK_BOOT_HOST_CAP];
        if (snprintf(joined, sizeof(joined), "%s%s%s", dir,
                     dir[1] ? "/" : "", comp) >=
            (int)sizeof(joined))
            return;
        if (*next && uk_boot_guest_resolve(bi->rootfs, joined,
                                           host, sizeof(host)))
            return;
        uk_boot_ldconf_glob(bi, cx, joined, next, hits, nhits,
                            comp_depth + 1);
        return;
    }
    { char dhost[UK_BOOT_HOST_CAP]; DIR *d; struct dirent *de;
      char names[128][256]; int nn = 0, a, b2;
      if (uk_boot_guest_resolve(bi->rootfs, dir, dhost,
                                sizeof(dhost)) ||
          !(d = opendir(dhost)))
          return;
      while ((de = readdir(d)) != NULL && nn < 128) {
          char gn[256];
          if (!strcmp(de->d_name, ".") ||
              !strcmp(de->d_name, ".."))
              continue;
          if (uk_host_public(bi->rootfs))
              uk_name_decode_comp(de->d_name, gn, sizeof(gn));
          else
              snprintf(gn, sizeof(gn), "%s", de->d_name);
          if (gn[0] == '.' && comp[0] != '.') continue;
          if (!uk_boot_glob_match(comp, gn) ||
              strlen(gn) >= 256)
              continue;
          snprintf(names[nn++], 256, "%s", gn);
      }
      closedir(d);
      for (a = 0; a < nn; a++)
          for (b2 = a + 1; b2 < nn; b2++)
              if (strcmp(names[a], names[b2]) > 0) {
                  char t[256];
                  snprintf(t, sizeof(t), "%s", names[a]);
                  snprintf(names[a], 256, "%s", names[b2]);
                  snprintf(names[b2], 256, "%s", t);
              }
      for (a = 0; a < nn && *nhits < 128; a++) {
          char joined[UK_BOOT_GUEST_CAP];
          if (snprintf(joined, sizeof(joined), "%s%s%s", dir,
                       dir[1] ? "/" : "", names[a]) >=
              (int)sizeof(joined))
              continue;
          uk_boot_ldconf_glob(bi, cx, joined, next, hits,
                              nhits, comp_depth + 1);
      } }
}
static void uk_boot_ldconf_add(uk_boot_dep_ctx *cx, const char *dir) {
    int i;
    /* XBIT-FIX21: 相对目录行真生效 (宿主 ldconfig 实测,
     * 按其 cwd; guest init cwd=/ 模型口径, 搜索面
     * expand_dir 补 /)。旧面整行忽略假红。hwcap 指令
     * ldconfig 忽略不作目录。 */
    if (!*dir || strlen(dir) >= UK_BOOT_GUEST_CAP) return;
    if (!strncmp(dir, "hwcap ", 6) || !strncmp(dir, "hwcap\t", 6))
        return;
    for (i = 0; i < cx->nldconf; i++)
        if (!strcmp(cx->ldconf[i], dir)) return;
    if (cx->nldconf < UK_BOOT_MAX_LDCONF)
        snprintf(cx->ldconf[cx->nldconf++], UK_BOOT_GUEST_CAP, "%s", dir);
}
static void uk_boot_ldconf_one(uk_boot_info *bi, uk_boot_dep_ctx *cx,
                               const char *guest_file, int depth) {
    char host[UK_BOOT_HOST_CAP], line[UK_BOOT_GUEST_CAP];
    FILE *f;
    if (depth > 2 ||
        uk_boot_guest_resolve(bi->rootfs, guest_file, host,
                              sizeof(host)))
        return;
    f = fopen(host, "r");
    if (!f) return;
    while (fgets(line, sizeof(line), f)) {
        char *p = line, *e;
        while (*p == ' ' || *p == '\t') p++;
        e = p + strlen(p);
        while (e > p && (e[-1] == '\n' || e[-1] == '\r' ||
                         e[-1] == ' ' || e[-1] == '\t'))
            *--e = 0;
        /* XBIT-FIX21: # 起注释 (含紧贴路径形, 宿主 ldconfig
         * 实测 /optlib#comment 与 /optlib #comment 均真
         * 生效; 空格后非 # token 仍属路径不截)。 */
        { char *hash = strchr(p, '#');
          if (hash) {
              *hash = 0; e = hash;
              while (e > p && (e[-1] == ' ' || e[-1] == '\t'))
                  *--e = 0;
          } }
        if (!*p) continue;
        if (!strncmp(p, "include ", 8) || !strncmp(p, "include\t", 8)) {
            char pat[UK_BOOT_GUEST_CAP];
            /* XBIT-FIX22: pattern 逐分量 glob 展开 (目录
             * 分量同 basename 面), 相对按 cwd=/, 命中
             * 全路径排序封顶 128。 */
            p += 8;
            while (*p == ' ' || *p == '\t') p++;
            if (p[0] == '/')
                snprintf(pat, sizeof(pat), "%s", p);
            else
                snprintf(pat, sizeof(pat), "/%s", p);
            { char (*hits)[UK_BOOT_GUEST_CAP] = malloc(128 * UK_BOOT_GUEST_CAP);
              int nhits = 0, a, b2;
              if (!hits) continue;
              /* 堆上命中表: 嵌套 include 各自独立不互覆。 */
              uk_boot_ldconf_glob(bi, cx, "/", pat + 1, hits,
                                  &nhits, 0);
              for (a = 0; a < nhits; a++)
                  for (b2 = a + 1; b2 < nhits; b2++)
                      if (strcmp(hits[a], hits[b2]) > 0) {
                          char t[UK_BOOT_GUEST_CAP];
                          snprintf(t, sizeof(t), "%s", hits[a]);
                          snprintf(hits[a], UK_BOOT_GUEST_CAP, "%s", hits[b2]);
                          snprintf(hits[b2], UK_BOOT_GUEST_CAP, "%s", t);
                      }
              for (a = 0; a < nhits; a++) {
                  char gf[UK_BOOT_GUEST_CAP];
                  snprintf(gf, sizeof(gf), "%s", hits[a]);
                  uk_boot_ldconf_one(bi, cx, gf, depth + 1);
              }
              free(hits); }
            continue;
        }
        uk_boot_ldconf_add(cx, p);
    }
    fclose(f);
}
static void uk_boot_ldconf_load(uk_boot_info *bi,
                                uk_boot_dep_ctx *cx) {
    if (cx->ldconf_loaded) return;
    cx->ldconf_loaded = 1;
    uk_boot_ldconf_one(bi, cx, "/etc/ld.so.conf", 0);
}

/* 展开 $ORIGIN/${ORIGIN}/$LIB/${LIB}/$PLATFORM/${PLATFORM}
 * (guest 平台 aarch64, 同 ld.so DST 展开; XBIT-FIX7 探针
 * 实证 $PLATFORM 旧面整 token 跳过致 needed-missing 假红)。
 * XBIT-FIX20: 裸 DST 后跟非标识符字符 (-/. 等) 即展开
 * (宿主实测 $ORIGIN-suffix/$LIB.suffix 真找到, 旧面只认
 * / 或串尾假红), 后跟标识符字符 ($ORIGINsuffix) 与未知
 * DST (${FOO}/$FOO-suffix) 不展开按字面保留 (宿主实测
 * 字面目录/文件真找到, 旧面整 token 跳过假红)。原样
 * 展开不加 cwd 前缀, 供 needed 展开后判斜杠。 */
static int uk_boot_dst_expand(const char *tok, const char *origin,
                              char *out, size_t cap) {
    size_t o = 0; const char *p = tok;
    while (*p) {
        const char *rep = NULL; size_t adv = 0;
        if (!strncmp(p, "${ORIGIN}", 9)) { rep = origin; adv = 9; }
        else if (!strncmp(p, "$ORIGIN", 7) &&
                 !(p[7] == '_' || (p[7] >= '0' && p[7] <= '9') ||
                   (p[7] >= 'A' && p[7] <= 'Z') ||
                   (p[7] >= 'a' && p[7] <= 'z'))) {
            rep = origin; adv = 7;
        } else if (!strncmp(p, "${LIB}", 6)) { rep = "lib"; adv = 6; }
        else if (!strncmp(p, "$LIB", 4) &&
                 !(p[4] == '_' || (p[4] >= '0' && p[4] <= '9') ||
                   (p[4] >= 'A' && p[4] <= 'Z') ||
                   (p[4] >= 'a' && p[4] <= 'z'))) {
            rep = "lib"; adv = 4;
        } else if (!strncmp(p, "${PLATFORM}", 11)) {
            rep = "aarch64"; adv = 11;
        } else if (!strncmp(p, "$PLATFORM", 9) &&
                   !(p[9] == '_' || (p[9] >= '0' && p[9] <= '9') ||
                     (p[9] >= 'A' && p[9] <= 'Z') ||
                     (p[9] >= 'a' && p[9] <= 'z'))) {
            rep = "aarch64"; adv = 9;
        }
        if (rep) {
            size_t rl = strlen(rep);
            if (o + rl >= cap) return -1;
            memcpy(out + o, rep, rl); o += rl; p += adv;
        } else {
            if (o + 1 >= cap) return -1;
            out[o++] = *p++;
        }
    }
    out[o] = 0;
    return o ? 0 : -1;
}
/* 搜索目录 token 展开 + 相对按 cwd。
 * XBIT-FIX18: 相对 token 按进程 cwd 解析 (宿主 ld.so
 * 实测, 非 $ORIGIN 相对; 旧面双假), guest init cwd
 * 为 / 故按 guest 根相对。 */
static int uk_boot_expand_dir_cwd(const char *tok,
                                  const char *origin,
                                  const char *cwd,
                                  char *out, size_t cap) {
    char tmp[UK_BOOT_GUEST_CAP];
    if (uk_boot_dst_expand(tok, origin, tmp, sizeof(tmp)))
        return -1;
    if (tmp[0] == '/')
        return snprintf(out, cap, "%s", tmp) >= (int)cap ? -1 : 0;
    /* XBIT-FIX31: 相对元素按进程 cwd (env -C 目录)。 */
    if (cwd && cwd[0] && strcmp(cwd, "/"))
        return snprintf(out, cap, "%s/%s", cwd, tmp) >=
               (int)cap ? -1 : 0;
    return snprintf(out, cap, "/%s", tmp) >= (int)cap ? -1 : 0;
}
static int uk_boot_expand_dir(const char *tok, const char *origin,
                              char *out, size_t cap) {
    return uk_boot_expand_dir_cwd(tok, origin, "/", out, cap);
}

static int uk_boot_check_needed(uk_boot_info *bi,
                                uk_boot_dep_ctx *cx,
                                const char *guest_obj,
                                const uint8_t *buf, size_t n,
                                int depth, char *err,
                                size_t errcap);
/* 单个 needed 候选 guest 路径: 命中普通文件返回 0 并填 host。 */
static int uk_boot_needed_try(uk_boot_info *bi, const char *guest,
                              char *host, size_t cap) {
    struct stat st;
    if (uk_boot_guest_resolve(bi->rootfs, guest, host, cap))
        return -1;
    if (stat(host, &st) || !S_ISREG(st.st_mode)) return -1;
    return 0;
}
/* XBIT-FIX17: 冒号分隔搜索目录表逐个试 (token 按所属
 * 对象 origin 展开 $ORIGIN/$LIB/$PLATFORM)。命中回 1。
 * XBIT-FIX18: 空元素 = cwd (宿主 ld.so 实测, strtok
 * 跳空旧面假红), guest init cwd 为 /; 整表为空串不
 * 算空元素 (宿主实测不找 cwd)。相对元素同按 cwd
 * (expand_dir)。 */
static int uk_boot_try_dir_list_cwd(uk_boot_info *bi,
                                    const char *list,
                                    const char *origin,
                                    const char *cwd,
                                    const char *needed,
                                    char *cand, size_t candcap,
                                    char *host, size_t hostcap) {
    char copy[UK_BOOT_GUEST_CAP], *p;
    if (!list || !list[0]) return 0;
    snprintf(copy, sizeof(copy), "%s", list);
    p = copy;
    for (;;) {
        char dir[UK_BOOT_GUEST_CAP], *colon = strchr(p, ':');
        if (colon) *colon = 0;
        if (!*p)
            /* XBIT-FIX31: 空元素 = cwd (env -C 目录)。 */
            snprintf(dir, sizeof(dir), "%s",
                     cwd && cwd[0] ? cwd : "/");
        else if (uk_boot_expand_dir_cwd(p, origin, cwd, dir,
                                        sizeof(dir)))
            dir[0] = 0;
        if (dir[0] &&
            snprintf(cand, candcap, "%s/%s", dir, needed) <
                (int)candcap &&
            !uk_boot_needed_try(bi, cand, host, hostcap))
            return 1;
        if (!colon) break;
        p = colon + 1;
    }
    return 0;
}
static int uk_boot_try_dir_list(uk_boot_info *bi, const char *list,
                                const char *origin,
                                const char *needed, char *cand,
                                size_t candcap, char *host,
                                size_t hostcap) {
    return uk_boot_try_dir_list_cwd(bi, list, origin, "/",
                                    needed, cand, candcap,
                                    host, hostcap);
}
static int uk_boot_rpath_push(uk_boot_dep_ctx *cx,
                              const char *rpath,
                              const char *origin) {
    if (!rpath[0] || cx->nrpath >= 32) return 0;
    snprintf(cx->rpath_stack[cx->nrpath],
             sizeof(cx->rpath_stack[0]), "%s", rpath);
    snprintf(cx->rpath_origin[cx->nrpath],
             sizeof(cx->rpath_origin[0]), "%s", origin);
    cx->nrpath++;
    return 1;
}
/* XBIT-FIX10: /etc/ld.so.cache 二进制本体解析。探针实证旧面
 * 假红: libc 只在 cache 指向的非标准目录 (ld.so.conf 目录
 * 面/默认目录均无) 时 needed-missing, loader 经 cache
 * 真能找到。口径同 ld.so 搜索序 (RUNPATH 后、默认目录前;
 * ld.so.conf 目录面为近似保留其后): 新格式
 * glibc-ld.so.cache1.1 (头 48B, 条目 24B flags/key/value/
 * osversion/hwcap, key/value 为文件内绝对偏移) 与旧格式
 * ld.so-1.7.0 (头 24B, 条目 12B) 均认; 只认 aarch64
 * flags (arch 位 0x0a00, 异架构条目不冒充命中), hwcap
 * 非零条目 doctor 无真机 hwcap 面跳过登记; 陈旧条目
 * (指向文件不存在) 回落后续目录面不假红; cache 缺失/
 * 畸形整表忽略同 ld.so, 不冒充无依赖。只读校验。 */
static void uk_boot_ldcache_load(uk_boot_info *bi,
                                 uk_boot_dep_ctx *cx) {
    char host[UK_BOOT_HOST_CAP];
    if (cx->ldcache_loaded) return;
    cx->ldcache_loaded = 1;
    if (uk_boot_guest_resolve(bi->rootfs, "/etc/ld.so.cache",
                              host, sizeof(host)) ||
        uk_boot_read_host(host, &cx->ldcache, &cx->ldcache_n))
        cx->ldcache = NULL, cx->ldcache_n = 0;
}
static int uk_boot_ldcache_str(const uint8_t *b, long n,
                               uint32_t off, char *out,
                               size_t cap) {
    const char *s;
    if ((long)off >= n) return -1;
    s = (const char *)b + off;
    if (!memchr(s, 0, (size_t)(n - (long)off)) || !*s ||
        strlen(s) >= cap)
        return -1;
    snprintf(out, cap, "%s", s);
    return 0;
}
static int uk_boot_ldcache_try(uk_boot_info *bi,
                               uk_boot_dep_ctx *cx,
                               const char *needed, char *cand,
                               size_t candcap, char *host,
                               size_t hostcap) {
    const uint8_t *b = cx->ldcache;
    long n = cx->ldcache_n;
    uint32_t nlibs, i;
    int is_new;
    if (!b || n < 24) return 0;
    if (!memcmp(b, "glibc-ld.so.cache1.1", 20)) is_new = 1;
    else if (!memcmp(b, "ld.so-1.7.0", 11)) is_new = 0;
    else return 0;
    nlibs = uk_e32(b + 20);
    if (nlibs > (1u << 20)) return 0;
    if (is_new && (n < 48 ||
                   (long)nlibs * 24 > n - 48)) return 0;
    if (!is_new && (long)nlibs * 12 > n - 24) return 0;
    for (i = 0; i < nlibs; i++) {
        const uint8_t *e = is_new ? b + 48 + (long)i * 24
                                  : b + 24 + (long)i * 12;
        uint32_t flags = uk_e32(e);
        char key[UK_BOOT_NAME_CAP], val[UK_BOOT_GUEST_CAP]; /* XBIT-FIX38 */
        if ((flags & 0xff00) != 0x0a00) continue;
        if (is_new && uk_e64(e + 16)) continue; /* hwcap 面 */
        if (uk_boot_ldcache_str(b, n, uk_e32(e + 4), key,
                                sizeof(key)) ||
            strcmp(key, needed) ||
            uk_boot_ldcache_str(b, n, uk_e32(e + 8), val,
                                sizeof(val)) ||
            val[0] != '/')
            continue;
        if (snprintf(cand, candcap, "%s", val) >= (int)candcap)
            continue;
        if (!uk_boot_needed_try(bi, cand, host, hostcap))
            return 1;
        /* 陈旧条目: 继续找同名条目/回落目录面 */
    }
    return 0;
}
/* DT_NEEDED 闭包: guest_obj 的每个 needed 须在 guest 内
 * 存在+可读+真 ELF, 其传递 needed 同查。 */
static int uk_boot_check_needed_inner(
                                uk_boot_info *bi,
                                uk_boot_dep_ctx *cx,
                                const char *guest_obj,
                                const uint8_t *buf, size_t n,
                                int depth, char *err,
                                size_t errcap,
                                char (*needed)[UK_BOOT_NEEDED_CAP],
                                uk_boot_verneed *vneed) {
    static const char *defdirs[] = {
        "/lib/aarch64-linux-gnu", "/usr/lib/aarch64-linux-gnu",
        "/lib", "/usr/lib", "/lib64", "/usr/lib64",
        "/usr/local/lib/aarch64-linux-gnu", "/usr/local/lib",
        NULL
    };
    /* XBIT-FIX39: needed/vneed 由 wrapper 堆分配传入。 */
    char rpath[UK_BOOT_GUEST_CAP], runpath[UK_BOOT_GUEST_CAP], origin[UK_BOOT_GUEST_CAP];
    const char *slash = strrchr(guest_obj, '/');
    int nneed, nvneed = 0, i;
    if (depth > 32) {
        uk_boot_set_code(bi, "needed-missing");
        snprintf(err, errcap,
                 "rootfs-boot: DT_NEEDED chain too deep at %s",
                 guest_obj);
        return -1;
    }
    nneed = uk_boot_elf_deps(buf, n, needed, UK_BOOT_MAX_NEEDED,
                             rpath, sizeof(rpath),
                             runpath, sizeof(runpath),
                             vneed, UK_BOOT_MAX_VERNEED, &nvneed);
    if (nneed < 0) {
        uk_boot_set_code(bi, "needed-not-elf");
        snprintf(err, errcap,
                 "rootfs-boot: %s malformed DT_NEEDED/dynamic "
                 "strings in rootfs", guest_obj);
        return -1;
    }
    /* XBIT-FIX6: VERNEED 要求的文件不在 DT_NEEDED 表内,
     * 要求无从对账 (loader 查不到该 map), 非弱即不假绿。 */
    for (i = 0; i < nvneed; i++) {
        int j, matched = 0;
        if (vneed[i].weak) continue;
        for (j = 0; j < nneed; j++)
            if (!strcmp(vneed[i].file, needed[j])) matched = 1;
        if (!matched) {
            uk_boot_set_code(bi, "needed-version-mismatch");
            snprintf(err, errcap,
                     "rootfs-boot: version %s required from %s "
                     "by %s but %s is not a DT_NEEDED of %s "
                     "in rootfs", vneed[i].version, vneed[i].file,
                     guest_obj, vneed[i].file, guest_obj);
            return -1;
        }
    }
    /* XBIT-FIX8: VERSYM 索引对账 (无 needed 的 provider
     * 已定义符号面同样查, 不在 !nneed 处跳过)。 */
    /* XBIT-FIX14/15: 消费侧 LOCAL/非默认可见性未定义不
     * 假绿 (同下调用面, 无 needed 的 provider 同样查; 先于
     * VERSYM 面, 带版本索引时不误报版本不符)。 */
    if (uk_boot_check_local_undef(bi, guest_obj, buf, n,
                                  err, errcap))
        return -1;
    if (uk_boot_check_versym(bi, guest_obj, buf, n, vneed,
                             nvneed, err, errcap))
        return -1;
    /* XBIT-FIX11: 登记作用域对象与非弱未定义符号 (无
     * needed 的对象同样登记, 其导出供作用域绑定)。 */
    uk_boot_scope_collect(cx, guest_obj, buf, n);
    if (!nneed) return 0;
    (void)slash;
    uk_boot_guest_origin(bi, guest_obj, origin, sizeof(origin));
    uk_boot_ldconf_load(bi, cx);
    for (i = 0; i < nneed; i++) {
        char cand[UK_BOOT_GUEST_CAP] = "", host[UK_BOOT_HOST_CAP] = "", ename[UK_BOOT_GUEST_CAP];
        int found = 0, j;
        /* XBIT-FIX19/20: needed 含 $ 先做 DST 展开
         * ($ORIGIN 按引用者目录、$LIB/$PLATFORM 同 RUNPATH
         * 面), 无斜杠形亦展开 (宿主实测 ${ORIGIN}.so 直开、
         * $LIB.so/x${PLATFORM}y 展开后无斜杠走目录搜索;
         * 旧面无斜杠字面搜索假红), 展开后含斜杠直开
         * (相对按 cwd, guest init 为 /, XBIT-FIX18)、
         * 无斜杠目录搜索; 未知 DST 字面保留同判。版本
         * 对账键仍用原 needed 串。展开超限致命缺失。 */
        if (strchr(needed[i], '$')) {
            if (uk_boot_dst_expand(needed[i], origin, ename,
                                   sizeof(ename)))
                ename[0] = 0;
        } else
            snprintf(ename, sizeof(ename), "%s", needed[i]);
        /* XBIT-FIX33/34: 已载 soname 满足 needed, 不再走
         * 目录搜索 (宿主实测); 斜杠形 needed 身份为路径
         * 不走 soname 面。直接 preload 条目 (kind0) 满足
         * 任意层, etc_early 只在登记 exec 代内; 搜索
         * provider/preload 传递 (kind1) 只满足更深层
         * (depth>=1) 且同 exec 代, 不满足 prog 直接
         * needed。provider 版本/符号对账在下同真查。 */
        if (ename[0] && !strchr(ename, '/')) {
            int li;
            for (li = 0; li < cx->nloaded && !found; li++)
                if (!strcmp(cx->loaded_soname[li], needed[i]) &&
                    (cx->loaded_kind[li] == 0
                         ? (!cx->loaded_etc[li] ||
                            cx->loaded_gen[li] == cx->exec_gen)
                         : (cx->loaded_gen[li] == cx->exec_gen &&
                            (depth >= 1 ||
                             /* XBIT-FIX35: 先条目深度0传递
                              * 满足后条目直接 needed。 */
                             (cx->preload_entry > 0 &&
                              cx->loaded_pre[li] > 0 &&
                              cx->loaded_pre[li] <
                                  cx->preload_entry &&
                              cx->loaded_pre_depth[li] == 0))))) {
                    snprintf(cand, sizeof(cand), "%s",
                             cx->loaded_guest[li]);
                    snprintf(host, sizeof(host), "%s",
                             cx->loaded_host[li]);
                    found = 1;
                }
        }
        if (found) {
            /* 已载 provider, 跳过搜索 */
        } else if (!ename[0]) {
            found = 0;
        } else if (strchr(ename, '/')) {
            if (ename[0] == '/')
                snprintf(cand, sizeof(cand), "%s", ename);
            else if (cx->ld_cwd[0] && strcmp(cx->ld_cwd, "/"))
                /* XBIT-FIX31: 相对 needed 按 env -C cwd。 */
                snprintf(cand, sizeof(cand), "%s/%s",
                         cx->ld_cwd, ename);
            else
                snprintf(cand, sizeof(cand), "/%s", ename);
            found = !uk_boot_needed_try(bi, cand, host,
                                        sizeof(host));
        } else {
            /* XBIT-FIX17: 引用者有 RUNPATH 时只查其 RUNPATH
             * (自身 RPATH 与祖先 RPATH 全失效, 宿主实测);
             * 无 RUNPATH 时自身 RPATH 先、祖先 RPATH 近到远
             * 传递生效。XBIT-FIX31: env 赋值 LD_LIBRARY_PATH
             * 插入 ld.so 序 (宿主实测 RUNPATH 面 LD 先于
             * RUNPATH, RPATH 面 RPATH 链先于 LD; LD 内
             * $ORIGIN 按主程序目录 XBIT-FIX32, 空/相对
             * 元素按 env -C cwd)。 */
            if (runpath[0]) {
                if (cx->ld_library_set)
                    found = uk_boot_try_dir_list_cwd(
                        bi, cx->ld_library_path,
                        cx->ld_origin[0] ? cx->ld_origin
                                         : origin, /* XBIT-FIX32 */
                        cx->ld_cwd, ename, cand, sizeof(cand),
                        host, sizeof(host));
                if (!found)
                    found = uk_boot_try_dir_list_cwd(
                        bi, runpath, origin, cx->ld_cwd, ename,
                        cand, sizeof(cand), host, sizeof(host));
            } else {
                int ri;
                found = uk_boot_try_dir_list_cwd(
                    bi, rpath, origin, cx->ld_cwd, ename, cand,
                    sizeof(cand), host, sizeof(host));
                for (ri = cx->nrpath - 1; ri >= 0 && !found; ri--)
                    found = uk_boot_try_dir_list_cwd(
                        bi, cx->rpath_stack[ri],
                        cx->rpath_origin[ri], cx->ld_cwd, ename,
                        cand, sizeof(cand), host, sizeof(host));
                if (!found && cx->ld_library_set)
                    found = uk_boot_try_dir_list_cwd(
                        bi, cx->ld_library_path,
                        cx->ld_origin[0] ? cx->ld_origin
                                         : origin, /* XBIT-FIX32 */
                        cx->ld_cwd, ename, cand, sizeof(cand),
                        host, sizeof(host));
            }
            /* XBIT-FIX10: ld.so.cache 本体 (RUNPATH 后、
             * ld.so.conf 目录近似面与默认目录前)。 */
            if (!found) {
                uk_boot_ldcache_load(bi, cx);
                found = uk_boot_ldcache_try(
                    bi, cx, ename, cand, sizeof(cand),
                    host, sizeof(host));
            }
            for (j = 0; j < cx->nldconf && !found; j++) {
                char dir[UK_BOOT_GUEST_CAP];
                /* XBIT-FIX7: ld.so.conf 目录同做 $LIB/
                 * $PLATFORM DST 展开 (绝对 token)。 */
                if (uk_boot_expand_dir(cx->ldconf[j], origin,
                                       dir, sizeof(dir)) ||
                    snprintf(cand, sizeof(cand), "%s/%s",
                             dir, ename) >=
                    (int)sizeof(cand))
                    continue;
                found = !uk_boot_needed_try(bi, cand, host,
                                            sizeof(host));
            }
            for (j = 0; defdirs[j] && !found; j++) {
                if (snprintf(cand, sizeof(cand), "%s/%s",
                             defdirs[j], ename) >=
                    (int)sizeof(cand))
                    continue;
                found = !uk_boot_needed_try(bi, cand, host,
                                            sizeof(host));
            }
        }
        if (!found) {
            uk_boot_set_code(bi, "needed-missing");
            snprintf(err, errcap,
                     "rootfs-boot: DT_NEEDED %s of %s not in "
                     "rootfs (guest-root search)", needed[i],
                     guest_obj);
            return -1;
        }
        { struct stat st; uint8_t *ib = NULL; long in = -1;
          uk_elf_info iinf; int seen = 0;
          if (stat(host, &st) || !(st.st_mode & 0444)) {
              uk_boot_set_code(bi, "needed-unreadable");
              snprintf(err, errcap,
                       "rootfs-boot: DT_NEEDED %s of %s exists "
                       "but unreadable mode=%04o in rootfs",
                       needed[i], guest_obj,
                       (unsigned)(st.st_mode & 07777));
              return -1;
          }
          if (uk_boot_read_host(host, &ib, &in) ||
              uk_elf_info_parse(ib, (size_t)in, &iinf)) {
              free(ib);
              uk_boot_set_code(bi, "needed-not-elf");
              snprintf(err, errcap,
                       "rootfs-boot: DT_NEEDED %s of %s exists "
                       "but not a valid ELF in rootfs",
                       needed[i], guest_obj);
              return -1;
          }
          /* XBIT-FIX34: 搜索找到的 provider 按其 DT_SONAME
           * 登记已载 (kind1), 后续更深层 needed 同 soname
           * 复用 (兄弟传递顺序敏感, 宿主实测 a 先 rc0 /
           * b 先 127); 无 soname 不登记, 文件名不冒充。 */
          { char soname[UK_BOOT_NAME_CAP]; /* XBIT-FIX38 */
            if (!uk_boot_elf_soname(ib, (size_t)in, soname,
                                    sizeof(soname)))
                uk_boot_loaded_register(cx, soname, cand, host,
                                        1, 0, cx->preload_entry,
                                        depth); }
          /* XBIT-FIX6: 版本对账在已访去重之前——同一
           * provider 被先前要求者验过, 不代表本要求者的
           * 版本也满足。provider 无 VERDEF 只警告续跑。 */
          { char defs[UK_BOOT_MAX_VERNEED][UK_BOOT_NAME_CAP];
            uint32_t defhash[UK_BOOT_MAX_VERNEED];
            int defndx[UK_BOOT_MAX_VERNEED];
            int has_verdef = 0, ndefs, v;
            ndefs = uk_boot_elf_verdefs(ib, (size_t)in, defs,
                                        defhash, defndx,
                                        UK_BOOT_MAX_VERNEED,
                                        &has_verdef);
            if (ndefs < 0) {
                free(ib);
                uk_boot_set_code(bi, "needed-not-elf");
                snprintf(err, errcap,
                         "rootfs-boot: DT_NEEDED %s of %s has "
                         "malformed VERDEF in rootfs",
                         needed[i], guest_obj);
                return -1;
            }
            if (has_verdef)
                for (v = 0; v < nvneed; v++) {
                    int t, ok = 0;
                    if (vneed[v].weak ||
                        strcmp(vneed[v].file, needed[i]))
                        continue;
                    /* XBIT-FIX7: 名+哈希成对才算相符。 */
                    for (t = 0; t < ndefs; t++)
                        if (!strcmp(defs[t], vneed[v].version) &&
                            defhash[t] == vneed[v].hash)
                            ok = 1;
                    if (!ok) {
                        free(ib);
                        uk_boot_set_code(bi,
                                         "needed-version-mismatch");
                        snprintf(err, errcap,
                                 "rootfs-boot: version %s not "
                                 "found in DT_NEEDED %s (%s) "
                                 "required by %s in rootfs",
                                 vneed[v].version, needed[i],
                                 cand, guest_obj);
                        return -1;
                    }
                }
            /* XBIT-FIX9: 版本化符号与 provider 导出绑定
             * (已访去重之前, 同版本对账口径)。 */
            if (has_verdef &&
                uk_boot_check_symbol_bind(
                    bi, guest_obj, buf, n, vneed, nvneed,
                    needed[i], cand, ib, (size_t)in, defs,
                    defndx, ndefs, err, errcap)) {
                free(ib);
                return -1;
            } }
          for (j = 0; j < cx->nvisited; j++)
              if (!strcmp(cx->visited[j], host)) seen = 1;
          if (seen) { free(ib); continue; }
          if (cx->nvisited >= UK_BOOT_MAX_VISITED) {
              free(ib);
              uk_boot_set_code(bi, "needed-missing");
              snprintf(err, errcap,
                       "rootfs-boot: DT_NEEDED closure too large "
                       "at %s of %s", needed[i], guest_obj);
              return -1;
          }
          snprintf(cx->visited[cx->nvisited++], UK_BOOT_HOST_CAP, "%s", host);
          /* XBIT-FIX17: 本对象有效 RPATH (无 RUNPATH 时)
           * 入祖先栈供传递依赖搜索, 回溯弹出。 */
          { int pushed = runpath[0] ? 0
                             : uk_boot_rpath_push(cx, rpath, origin);
            int rc = uk_boot_check_needed(bi, cx, cand, ib,
                                          (size_t)in, depth + 1,
                                          err, errcap);
            if (pushed) cx->nrpath--;
            if (rc) {
                free(ib);
                return -1;
            } }
          free(ib); }
    }
    return 0;
}


/* XBIT-FIX39: needed/verneed 表堆分配 wrapper (长路径帽
 * 2048 后单帧表 ~200KB, 递归深度 32 栈面不可承受);
 * OOM 响亮 needed-missing 不假绿。 */
static int uk_boot_check_needed(uk_boot_info *bi,
                                uk_boot_dep_ctx *cx,
                                const char *guest_obj,
                                const uint8_t *buf, size_t n,
                                int depth, char *err,
                                size_t errcap) {
    char (*needed)[UK_BOOT_NEEDED_CAP] =
        malloc(sizeof(*needed) * UK_BOOT_MAX_NEEDED);
    uk_boot_verneed *vneed =
        malloc(sizeof(*vneed) * UK_BOOT_MAX_VERNEED);
    int rc;
    if (!needed || !vneed) {
        free(needed); free(vneed);
        uk_boot_set_code(bi, "needed-missing");
        snprintf(err, errcap,
                 "rootfs-boot: DT_NEEDED table alloc failed "
                 "at %s", guest_obj);
        return -1;
    }
    rc = uk_boot_check_needed_inner(bi, cx, guest_obj, buf, n,
                                    depth, err, errcap,
                                    needed, vneed);
    free(needed); free(vneed);
    return rc;
}

/* XBIT-FIX24: env 形 shebang 追 prog。旧面 #!/usr/bin/env
 * prog 只验 env 本体, prog 缺失/不在 PATH/prog needed
 * 缺失全假绿 (宿主实测 env 找不到 prog rc=127, 无 -S
 * 多词参数 kernel 作单 arg 传 env rc=125), preload
 * $ORIGIN/RUNPATH 按 env 而非 prog。以下解析 shebang
 * 解释器+可选参数, env 参数单 token 或 -S 分词 (跳
 * -i/-u/-C/信号选项与 VAR=val; -i 清 PATH 回 execvp
 * 缺省 /bin:/usr/bin, PATH= 赋值改搜索路), prog 含
 * 斜杠按 guest 路径 (相对按 cwd=/ 或 -C 目录), 无斜杠
 * 按模型 PATH 搜索 (doctor 无 guest 环境面, 典型 PATH
 * 口径登记); prog 入 interp 链同查, 主程序解析穿 env。
 * -S 引号/转义不建模登记。只读校验, 写/读/删保留。 */
static int uk_boot_parse_shebang(const uint8_t *ib, long in,
                                 char *interp, size_t icap,
                                 char *arg, size_t acap) {
    char line[4096], *p, *e; /* XBIT-FIX37: 长 #! 行 */
    size_t m;
    if (in < 2 || ib[0] != '#' || ib[1] != '!') return -1;
    m = (size_t)in < sizeof(line) - 1 ? (size_t)in
                                      : sizeof(line) - 1;
    memcpy(line, ib, m); line[m] = 0;
    p = line + 2;
    while (*p == ' ' || *p == '\t') p++;
    e = p;
    while (*e && *e != ' ' && *e != '\t' && *e != '\n' &&
           *e != '\r')
        e++;
    if (e == p || (size_t)(e - p) >= icap) return -1;
    memcpy(interp, p, (size_t)(e - p));
    interp[e - p] = 0;
    p = e;
    while (*p == ' ' || *p == '\t') p++;
    e = p + strlen(p);
    while (e > p && (e[-1] == ' ' || e[-1] == '\t' ||
                     e[-1] == '\n' || e[-1] == '\r'))
        *--e = 0;
    if (strlen(p) >= acap) return -1;
    snprintf(arg, acap, "%s", p);
    return 0;
}
static int uk_boot_is_env(const char *interp) {
    const char *b = strrchr(interp, '/');
    return !strcmp(b ? b + 1 : interp, "env");
}

/* XBIT-FIX25: env -S 真分词。fix24 只 strtok 空白分词+
 * 剥整 token 外层引号: 带空格路径 prog/PATH 假红, 坏
 * 转义误报 interp-missing, 注释/\c/\_ 形假红或假绿。
 * 宿主 GNU env 实测钉版: 单/双引号拼接; 裸面与双引号
 * 转义集 \f\n\r\t\v\"\#\$\'\\, \_ 裸面作分隔/双引号内
 * 作空格, \c 裸面截断余串/双引号内拒; 单引号内仅 \\
 * 与 \' 特殊其余字面; # 仅 token 首作注释; 坏转义/
 * 未闭合引号/尾随反斜杠响亮拒 (宿主 rc=125)。
 * 回 1 token / 0 串终 (含注释与 \c 截断) / -1 坏形 /
 * -2 过长。只读校验, 写/读/删保留。 */
static int uk_boot_env_escape(char e, char *out) {
    switch (e) {
    case 'f': *out = '\f'; return 0;
    case 'n': *out = '\n'; return 0;
    case 'r': *out = '\r'; return 0;
    case 't': *out = '\t'; return 0;
    case 'v': *out = '\v'; return 0;
    case '"': case '#': case '$': case '\'': case '\\':
        *out = e; return 0;
    default: return -1;
    }
}
static int uk_boot_env_next_token(const char **pp, char *out,
                                  size_t cap) {
    const char *p = *pp;
    size_t len = 0;
    int started = 0;
    for (;;) {
        while (*p == ' ' || *p == '\t') p++;
        if (p[0] == '\\' && p[1] == '_') { p += 2; continue; }
        break;
    }
    if (!*p || *p == '#') { *pp = p; return 0; }
    while (*p) {
        char c = *p;
        if (c == ' ' || c == '\t') { p++; break; }
        if (c == '\\' && p[1] == '_') { p += 2; break; }
        if (c == '\\' && p[1] == 'c') {
            while (*p) p++;
            break;
        }
        if (c == '\'') {
            started = 1; p++;
            while (*p && *p != '\'') {
                char ch;
                if (p[0] == '\\' &&
                    (p[1] == '\'' || p[1] == '\\')) {
                    ch = p[1]; p += 2;
                } else ch = *p++;
                if (len + 1 >= cap) return -2;
                out[len++] = ch;
            }
            if (!*p) return -1;
            p++; continue;
        }
        if (c == '"') {
            started = 1; p++;
            while (*p && *p != '"') {
                char ch;
                if (*p == '\\') {
                    if (!p[1] || p[1] == 'c') return -1;
                    if (p[1] == '_') ch = ' ';
                    else if (uk_boot_env_escape(p[1], &ch))
                        return -1;
                    p += 2;
                } else ch = *p++;
                if (len + 1 >= cap) return -2;
                out[len++] = ch;
            }
            if (!*p) return -1;
            p++; continue;
        }
        if (c == '\\') {
            char ch;
            if (!p[1] || uk_boot_env_escape(p[1], &ch))
                return -1;
            p += 2; started = 1;
            if (len + 1 >= cap) return -2;
            out[len++] = ch;
            continue;
        }
        started = 1;
        if (len + 1 >= cap) return -2;
        out[len++] = *p++;
    }
    *pp = p; out[len] = 0;
    return started ? 1 : 0;
}

/* XBIT-FIX26: 信号选项值校验。宿主 GNU env 9.4 实测:
 * --block-signal=BOGUS rc125; 逗号表/大小写/SIG 前缀/
 * RTMIN/RTMAX/空值合法; 数字 1-31/34-64 合法, 0/32/33
 * 非法; ignore/default 对 KILL/STOP rc125, block 合法。
 * kind 0=block 1=ignore 2=default。只读校验。 */
static int uk_boot_env_signal_ok(const char *val, int kind) {
    static const char *names[] = {
        "HUP","INT","QUIT","ILL","TRAP","ABRT","BUS","FPE",
        "KILL","USR1","SEGV","USR2","PIPE","ALRM","TERM",
        "STKFLT","CHLD","CONT","STOP","TSTP","TTIN","TTOU",
        "URG","XCPU","XFSZ","VTALRM","PROF","WINCH","IO",
        "PWR","SYS"};
    const char *p = val;
    if (!*p) return 1;
    for (;;) {
        const char *comma = strchr(p, ',');
        size_t len = comma ? (size_t)(comma - p) : strlen(p);
        if (len) {
            char buf[32]; const char *s; int num = -1, i;
            if (len >= sizeof(buf)) return 0;
            for (i = 0; i < (int)len; i++)
                buf[i] = (p[i] >= 'a' && p[i] <= 'z')
                    ? (char)(p[i] - 'a' + 'A') : p[i];
            buf[len] = 0; s = buf;
            if (!strncmp(s, "SIG", 3) && s[3]) s += 3;
            if (s[0] >= '0' && s[0] <= '9') {
                num = 0;
                for (i = 0; s[i]; i++) {
                    if (s[i] < '0' || s[i] > '9') return 0;
                    num = num * 10 + (s[i] - '0');
                    if (num > 999) return 0;
                }
                if (!((num >= 1 && num <= 31) ||
                      (num >= 34 && num <= 64))) return 0;
            } else if (!strncmp(s, "RTMIN", 5) ||
                       !strncmp(s, "RTMAX", 5)) {
                const char *q = s + 5; int off = 0;
                num = (s[2] == 'M' && s[3] == 'I') ? 34 : 64;
                if (*q == '+' || *q == '-') {
                    q++;
                    if (!*q) return 0;
                    for (; *q; q++) {
                        if (*q < '0' || *q > '9') return 0;
                        off = off * 10 + (*q - '0');
                    }
                    if (off > 30) return 0;
                } else if (*q) return 0;
            } else {
                if (!strcmp(s, "IOT")) num = 6;
                else if (!strcmp(s, "CLD")) num = 17;
                else if (!strcmp(s, "POLL")) num = 29;
                else if (!strcmp(s, "UNUSED")) num = 31;
                else for (i = 0; i < 31; i++)
                    if (!strcmp(s, names[i])) num = i + 1;
                if (num < 0) return 0;
            }
            if (kind != 0 && (num == 9 || num == 19)) return 0;
        }
        if (!comma) break;
        p = comma + 1;
    }
    return 1;
}

/* XBIT-FIX27: 长选项唯一前缀缩写 (getopt_long 口径,
 * 宿主 GNU env 9.4 实测): 精确名优先, 唯一前缀合法,
 * 歧义 (--i/--ignore/--d/--de) 与未知同拒。kind:
 * 0 无参 1 必参 2 可选参 (=值) 3 信号可选参 (val
 * 为信号 kind 0/1/2)。回表下标, -1 未知/歧义;
 * *valp 指向 = 后值或 NULL。 */
static const struct { const char *n; int kind, val; }
uk_boot_env_longopts[] = {
    {"ignore-environment", 0, 0}, {"null", 0, 0},
    {"unset", 1, 0}, {"chdir", 1, 1},
    {"split-string", 1, 2},
    {"block-signal", 3, 0}, {"default-signal", 3, 2},
    {"ignore-signal", 3, 1},
    {"list-signal-handling", 0, 0}, {"debug", 0, 0},
    {"help", 0, 1}, {"version", 0, 1}};
static int uk_boot_env_long_match(const char *tok,
                                  const char **valp) {
    const char *eq = strchr(tok + 2, '=');
    size_t nl = eq ? (size_t)(eq - (tok + 2))
                   : strlen(tok + 2);
    int i, hit = -1, n = (int)(sizeof(uk_boot_env_longopts) /
                               sizeof(uk_boot_env_longopts[0]));
    *valp = eq ? eq + 1 : NULL;
    if (!nl) return -1;
    for (i = 0; i < n; i++) {
        const char *name = uk_boot_env_longopts[i].n;
        if (strlen(name) == nl &&
            !strncmp(tok + 2, name, nl)) return i;
        if (!strncmp(name, tok + 2, nl)) {
            if (hit >= 0) return -1; /* 歧义 */
            hit = i;
        }
    }
    return hit;
}

/* XBIT-FIX28: 嵌套 -S/--split-string 递归拼接 (宿主
 * GNU env 9.4 实测): 内层参数分词后拼入同一 argv 流,
 * 赋值/--/-C 末胜/-0/PATH 状态跨层共享, 选项参数可
 * 跨层取 (-u 参数为字面 -S 不解释)。分词栈深封顶 16
 * 层响亮拒 (宿主无此界, 登记)。 */
typedef struct { char buf[512]; const char *cur; }
    uk_boot_env_level;
static int uk_boot_env_stack_next(uk_boot_env_level *lv,
                                  int *depthp, char *out,
                                  size_t cap) {
    while (*depthp >= 0) {
        int rc = uk_boot_env_next_token(&lv[*depthp].cur,
                                        out, cap);
        if (rc) return rc;
        (*depthp)--;
    }
    return 0;
}
static int uk_boot_env_stack_push(uk_boot_env_level *lv,
                                  int *depthp, const char *s) {
    if (*depthp + 1 >= 16) return -1;
    if (strlen(s) >= sizeof(lv[0].buf)) return -2;
    (*depthp)++;
    snprintf(lv[*depthp].buf, sizeof(lv[0].buf), "%s", s);
    lv[*depthp].cur = lv[*depthp].buf;
    return 0;
}

/* 回 0 并填 prog guest 路径; 回 1 无 prog (env 只打印
 * 环境退出, 不追); 回 -1 失败已登记 reason_code。 */
static int uk_boot_env_prog(uk_boot_info *bi,
                            uk_boot_dep_ctx *cx,
                            const char *arg,
                            char *prog, size_t cap,
                            char *err, size_t errcap) {
    char path_model[512] =
        "/usr/local/sbin:/usr/local/bin:/usr/sbin:"
        "/usr/bin:/sbin:/bin";
    char chdir_guest[256] = "", progname[256] = "";
    int chdir_set = 0; /* XBIT-FIX25 */
    int null_opt = 0; /* XBIT-FIX26 */
    int env_cleared = 0; /* XBIT-FIX30 */
    /* XBIT-FIX31: LD 面本地状态起于上层 env 继承值,
     * -i/-/--ignore-environment 清、-u 精确名清、赋值
     * 末胜; prog 成功才写回 cx (无 prog/help 不生效,
     * env 本体 needed 已先查不受赋值影响)。 */
    char ld_lib[UK_BOOT_GUEST_CAP] = "", ld_pre[UK_BOOT_GUEST_CAP] = "";
    int ld_lib_set = 0, ld_pre_set = 0;
    if (cx) {
        snprintf(ld_lib, sizeof(ld_lib), "%s",
                 cx->ld_library_path);
        snprintf(ld_pre, sizeof(ld_pre), "%s", cx->ld_preload);
        ld_lib_set = cx->ld_library_set;
        ld_pre_set = cx->ld_preload_set;
    }
    const char *rest = NULL;
    if (!arg || !*arg) return 1;
    /* XBIT-FIX28: 顶层单参 -[iv]*S 组合形 (宿主 -iS/-ivS/
     * -viS/-S附着 合法, -iS 缺参响亮拒走既有面)。
     * XBIT-FIX29: 前缀扩 [iv0]* (宿主 -0S 无 prog 合法、
     * 带 prog 由 null_opt 响亮拒, -iv/-i0 组合无 prog
     * 合法), -[iv0]*u 附着名为 unset 无 prog 合法
     * (名含 = 拒; 余串整段为名含空格, 宿主同口径),
     * -[iv0]*C 附着目录无命令宿主 rc125 维持响亮拒。 */
    if (arg[0] == '-' && arg[1] && arg[1] != '-') {
        size_t k = 1;
        int clr = 0, nul = 0;
        while (arg[k] == 'i' || arg[k] == 'v' ||
               arg[k] == '0') {
            if (arg[k] == 'i') clr = 1;
            if (arg[k] == '0') nul = 1;
            k++;
        }
        if (arg[k] == 'S' && arg[k + 1]) {
            rest = arg + k + 1 +
                   (arg[k + 1] == ' ' || arg[k + 1] == '\t');
            null_opt = nul;
            if (clr) {
                env_cleared = 1; /* XBIT-FIX30 */
                ld_lib_set = ld_pre_set = 0; /* XBIT-FIX31 */
                snprintf(path_model, sizeof(path_model),
                         "/bin:/usr/bin");
            }
        } else if (!arg[k] && k > 1) {
            return 1; /* -[iv0]+ 无 prog, 打印环境退出 */
        } else if (arg[k] == 'u' && arg[k + 1] &&
                   (clr || !strchr(arg + k + 1, '='))) {
            /* XBIT-FIX30: -i 清环境后 unset 坏名不校验
             * (宿主 -iu=FOO rc0, -u=FOO rc125)。 */
            return 1; /* unset 附着名, 无 prog */
        }
    }
    if (!rest && arg[0] == '-' && arg[1] == '-') {
        /* XBIT-FIX27: 顶层单参长选项唯一前缀; split-string
         * 前缀形 (--split=/--s= 与空格形) 同精确名。 */
        const char *val = NULL, *sp = strchr(arg, ' ');
        char word[64];
        int li;
        li = uk_boot_env_long_match(arg, &val);
        if (li >= 0 && val &&
            uk_boot_env_longopts[li].kind == 1 &&
            uk_boot_env_longopts[li].val == 2)
            rest = val; /* =值含空格整串 (shebang 单参) */
        else if (sp && (size_t)(sp - arg) < sizeof(word)) {
            memcpy(word, arg, (size_t)(sp - arg));
            word[sp - arg] = 0;
            li = uk_boot_env_long_match(word, &val);
            if (li >= 0 && !val &&
                uk_boot_env_longopts[li].kind == 1 &&
                uk_boot_env_longopts[li].val == 2)
                rest = sp + 1;
        }
    }
    if (!rest) {
        if (arg[0] == '-') {
            if (!strcmp(arg, "-i") || !strcmp(arg, "-") ||
                !strcmp(arg, "-0") || !strcmp(arg, "-v"))
                return 1;
            if (arg[1] == '-') {
                const char *val = NULL;
                int li = uk_boot_env_long_match(arg, &val);
                if (li >= 0) {
                    int kind = uk_boot_env_longopts[li].kind;
                    if (kind == 0 && !val) return 1;
                    if (kind == 3 && (!val ||
                        uk_boot_env_signal_ok(
                            val,
                            uk_boot_env_longopts[li].val)))
                        return 1;
                    if (kind == 1 && val &&
                        uk_boot_env_longopts[li].val == 0 &&
                        *val && !strchr(val, '='))
                        return 1;
                }
            }
            uk_boot_set_code(bi, "init-bad-shebang");
            snprintf(err, errcap,
                     "rootfs-boot: env shebang argument %s "
                     "needs -S in rootfs", arg);
            return -1;
        }
        /* XBIT-FIX30: 顶层单参含 = 为赋值无 prog。 */
        if (strchr(arg, '=')) return 1;
        if (strlen(arg) >= sizeof(progname)) goto too_long;
        snprintf(progname, sizeof(progname), "%s", arg);
    } else {
        /* XBIT-FIX25: 真分词全串校验 (prog 后坏转义宿主
         * 亦 rc=125), 赋值后选项面关闭, -- 后赋值仍解析,
         * -C 最终目录校验 (多次末者胜, 不存在/非目录/空
         * 或无 prog 响亮 init-bad-shebang, 宿主 rc=125)。 */
        /* XBIT-FIX28: 分词栈, 嵌套 -S 拼入同一 token 流。 */
        uk_boot_env_level levels[16];
        int depth = -1;
        char tokbuf[512];
        int endopts = 0, seen_assign = 0, have_prog = 0;
        int unset_bad = 0; /* XBIT-FIX30: 延迟校验, -i 可免 */
        if (strlen(rest) >= sizeof(tokbuf)) goto too_long;
        if (uk_boot_env_stack_push(levels, &depth, rest))
            goto too_long;
        for (;;) {
            int trc = uk_boot_env_stack_next(levels, &depth,
                                             tokbuf,
                                             sizeof(tokbuf));
            char *tok = tokbuf;
            if (trc < 0) {
                if (trc == -2) goto too_long;
                goto bad_arg;
            }
            if (!trc) break;
            if (have_prog) continue;
            if (!endopts && !seen_assign &&
                !strcmp(tok, "--")) {
                endopts = 1; continue;
            }
            if (!endopts && !seen_assign &&
                !strcmp(tok, "-")) {
                /* XBIT-FIX30: 裸 - 同 -i 且关闭选项面
                 * (宿主 - -i/-- 均作 prog 名 127, 赋值仍
                 * 解析)。 */
                env_cleared = 1;
                ld_lib_set = ld_pre_set = 0; /* XBIT-FIX31 */
                seen_assign = 1;
                snprintf(path_model, sizeof(path_model),
                         "/bin:/usr/bin");
                continue;
            }
            if (!endopts && !seen_assign &&
                tok[0] == '-' && tok[1]) {
                if (!strcmp(tok, "-i")) {
                    env_cleared = 1; /* XBIT-FIX30 */
                    ld_lib_set = ld_pre_set = 0; /* XBIT-FIX31 */
                    snprintf(path_model, sizeof(path_model),
                             "/bin:/usr/bin");
                    continue;
                }
                /* XBIT-FIX27: 长选项唯一前缀分发 (歧义/未知
                 * 响亮拒, 无参带 =值拒, help/version 打印
                 * 后退出不追 prog); XBIT-FIX28 嵌套
                 * split-string 入栈拼接, help 前排空全栈
                 * 分词校验 (宿主全串先分词, help 后坏转义
                 * 仍 rc125); XBIT-FIX26 信号值/-0/-u 名
                 * 校验口径不变。 */
                if (tok[1] == '-') {
                    const char *val = NULL;
                    int li = uk_boot_env_long_match(tok, &val);
                    int kind, lv;
                    if (li < 0) goto bad_arg;
                    kind = uk_boot_env_longopts[li].kind;
                    lv = uk_boot_env_longopts[li].val;
                    if (kind == 0) {
                        if (val) goto bad_arg;
                        if (lv == 1) { /* help/version */
                            char drain[512];
                            int drc;
                            while ((drc =
                                uk_boot_env_stack_next(
                                    levels, &depth, drain,
                                    sizeof(drain))) > 0) ;
                            if (drc < 0) {
                                if (drc == -2) goto too_long;
                                goto bad_arg;
                            }
                            return 1;
                        }
                        if (!strcmp(uk_boot_env_longopts[li].n,
                                    "ignore-environment")) {
                            env_cleared = 1; /* XBIT-FIX30 */
                            ld_lib_set = ld_pre_set = 0;
                            snprintf(path_model,
                                     sizeof(path_model),
                                     "/bin:/usr/bin");
                        }
                        else if (!strcmp(
                                     uk_boot_env_longopts[li].n,
                                     "null"))
                            null_opt = 1;
                        continue;
                    }
                    if (kind == 3) {
                        if (val &&
                            !uk_boot_env_signal_ok(val, lv))
                            goto bad_arg;
                        continue;
                    }
                    if (lv == 2) { /* XBIT-FIX28 嵌套 split */
                        char abuf[512];
                        int prc;
                        if (!val) {
                            int arc = uk_boot_env_stack_next(
                                levels, &depth, abuf,
                                sizeof(abuf));
                            if (arc < 0) {
                                if (arc == -2) goto too_long;
                                goto bad_arg;
                            }
                            if (!arc) goto bad_arg;
                            val = abuf;
                        }
                        prc = uk_boot_env_stack_push(
                            levels, &depth, val);
                        if (prc == -2) goto too_long;
                        if (prc) goto bad_arg;
                        continue;
                    }
                    if (!val) {
                        char abuf[512];
                        int arc = uk_boot_env_stack_next(
                            levels, &depth, abuf,
                            sizeof(abuf));
                        if (arc < 0) {
                            if (arc == -2) goto too_long;
                            goto bad_arg;
                        }
                        if (!arc) goto bad_arg;
                        if (lv == 0) {
                            /* XBIT-FIX30: 空名/含 = 延迟校验 */
                            if (!abuf[0] || strchr(abuf, '='))
                                unset_bad = 1;
                            if (!strcmp(abuf,
                                        "LD_LIBRARY_PATH"))
                                ld_lib_set = 0;
                            if (!strcmp(abuf, "LD_PRELOAD"))
                                ld_pre_set = 0;
                        } else {
                            if (strlen(abuf) >=
                                sizeof(chdir_guest))
                                goto bad_arg;
                            snprintf(chdir_guest,
                                     sizeof(chdir_guest),
                                     "%s", abuf);
                            chdir_set = 1;
                        }
                        continue;
                    }
                    if (lv == 0) {
                        if (!*val || strchr(val, '='))
                            unset_bad = 1; /* XBIT-FIX30 */
                        /* XBIT-FIX31: -u 精确名清 LD 面。 */
                        if (!strcmp(val, "LD_LIBRARY_PATH"))
                            ld_lib_set = 0;
                        if (!strcmp(val, "LD_PRELOAD"))
                            ld_pre_set = 0;
                    } else {
                        if (strlen(val) >= sizeof(chdir_guest))
                            goto bad_arg;
                        snprintf(chdir_guest,
                                 sizeof(chdir_guest), "%s", val);
                        chdir_set = 1;
                    }
                    continue;
                }
                if (tok[1] != '-') {
                    size_t k; int ok = 1, clr = 0;
                    for (k = 1; tok[k] && ok; k++) {
                        char c = tok[k];
                        if (c == 'i') clr = 1;
                        else if (c == 'v') ;
                        else if (c == '0') null_opt = 1;
                        else if (c == 'S') {
                            /* XBIT-FIX28: 嵌套 -S, 附着余串
                             * 或下一 token 为内层串入栈。 */
                            const char *val = tok + k + 1;
                            char abuf[512];
                            int prc;
                            if (!*val) {
                                int arc =
                                    uk_boot_env_stack_next(
                                        levels, &depth, abuf,
                                        sizeof(abuf));
                                if (arc < 0) {
                                    if (arc == -2)
                                        goto too_long;
                                    goto bad_arg;
                                }
                                if (!arc) goto bad_arg;
                                val = abuf;
                            }
                            prc = uk_boot_env_stack_push(
                                levels, &depth, val);
                            if (prc == -2) goto too_long;
                            if (prc) goto bad_arg;
                            break;
                        }
                        else if (c == 'u' || c == 'C') {
                            const char *val = tok + k + 1;
                            char abuf[512];
                            if (!*val) {
                                int arc =
                                    uk_boot_env_stack_next(
                                        levels, &depth, abuf,
                                        sizeof(abuf));
                                if (arc < 0) {
                                    if (arc == -2)
                                        goto too_long;
                                    goto bad_arg;
                                }
                                if (!arc) goto bad_arg;
                                val = abuf;
                            }
                            if (c == 'u') {
                                /* XBIT-FIX30: 空名/含 = 延迟 */
                                if (!*val || strchr(val, '='))
                                    unset_bad = 1;
                                if (!strcmp(val,
                                            "LD_LIBRARY_PATH"))
                                    ld_lib_set = 0;
                                if (!strcmp(val, "LD_PRELOAD"))
                                    ld_pre_set = 0;
                            } else if (strlen(val) >=
                                       sizeof(chdir_guest))
                                ok = 0;
                            else {
                                snprintf(chdir_guest,
                                         sizeof(chdir_guest),
                                         "%s", val);
                                chdir_set = 1;
                            }
                            break;
                        } else ok = 0;
                    }
                    if (ok) {
                        if (clr) {
                            env_cleared = 1; /* XBIT-FIX30 */
                            ld_lib_set = ld_pre_set = 0;
                            snprintf(path_model,
                                     sizeof(path_model),
                                     "/bin:/usr/bin");
                        }
                        continue;
                    }
                }
                goto bad_arg;
            }
            {   char *eq = strchr(tok, '=');
                /* XBIT-FIX30: 赋值位任意含 = token 均赋值
                 * (宿主 =x/FOO-BAR=1/1FOO=1/-=x 后 -- 均
                 * rc0), 名不校验; PATH 精确名才改模型。 */
                if (eq) {
                    seen_assign = 1;
                    /* XBIT-FIX31: LD 精确名赋值入本地面。 */
                    if (eq - tok == 15 &&
                        !strncmp(tok, "LD_LIBRARY_PATH", 15)) {
                        if (strlen(eq + 1) >= sizeof(ld_lib))
                            goto too_long;
                        snprintf(ld_lib, sizeof(ld_lib), "%s",
                                 eq + 1);
                        ld_lib_set = 1;
                    } else if (eq - tok == 10 &&
                               !strncmp(tok, "LD_PRELOAD", 10)) {
                        if (strlen(eq + 1) >= sizeof(ld_pre))
                            goto too_long;
                        snprintf(ld_pre, sizeof(ld_pre), "%s",
                                 eq + 1);
                        ld_pre_set = 1;
                    } else if (eq - tok == 4 &&
                        !strncmp(tok, "PATH", 4)) {
                        if (strlen(eq + 1) >=
                            sizeof(path_model))
                            goto too_long;
                        snprintf(path_model,
                                 sizeof(path_model),
                                 "%s", eq + 1);
                    }
                    continue;
                } }
            if (strlen(tok) >= sizeof(progname)) goto too_long;
            snprintf(progname, sizeof(progname), "%s", tok);
            have_prog = 1;
        }
        /* XBIT-FIX30: unset 坏名未清环境才拒 (help 已
         * 先行返回, 宿主 -u=FOO --help rc0)。 */
        if (unset_bad && !env_cleared) goto bad_arg;
        if (null_opt && have_prog) goto bad_arg; /* XBIT-FIX26 */
        if (chdir_set) {
            char cand[UK_BOOT_GUEST_CAP], host[UK_BOOT_HOST_CAP];
            struct stat st;
            if (!have_prog || !chdir_guest[0])
                goto bad_arg;
            if (chdir_guest[0] == '/')
                snprintf(cand, sizeof(cand), "%s",
                         chdir_guest);
            else
                snprintf(cand, sizeof(cand), "/%s",
                         chdir_guest);
            if (uk_boot_guest_resolve(bi->rootfs, cand, host,
                                      sizeof(host)) ||
                stat(host, &st) || !S_ISDIR(st.st_mode))
                goto bad_arg;
        }
        if (!have_prog) return 1;
    }
    if (strchr(progname, '/')) {
        int w;
        if (progname[0] == '/')
            w = snprintf(prog, cap, "%s", progname);
        else if (chdir_guest[0] == '/')
            w = snprintf(prog, cap, "%s/%s", chdir_guest,
                         progname);
        else if (chdir_guest[0])
            w = snprintf(prog, cap, "/%s/%s", chdir_guest,
                         progname);
        else
            w = snprintf(prog, cap, "/%s", progname);
        if (w >= (int)cap) goto too_long;
        if (cx) { /* XBIT-FIX31: prog 成功写回 LD 面 */
            snprintf(cx->ld_library_path,
                     sizeof(cx->ld_library_path), "%s", ld_lib);
            snprintf(cx->ld_preload, sizeof(cx->ld_preload),
                     "%s", ld_pre);
            cx->ld_library_set = ld_lib_set;
            cx->ld_preload_set = ld_pre_set;
            if (chdir_guest[0] == '/')
                snprintf(cx->ld_cwd, sizeof(cx->ld_cwd),
                         "%s", chdir_guest);
            else if (chdir_guest[0])
                snprintf(cx->ld_cwd, sizeof(cx->ld_cwd),
                         "/%s", chdir_guest);
            else
                snprintf(cx->ld_cwd, sizeof(cx->ld_cwd), "/");
        }
        return 0;
    }
    {   char copy[512], *p = copy;
        snprintf(copy, sizeof(copy), "%s", path_model);
        for (;;) {
            char cand[UK_BOOT_GUEST_CAP], host[UK_BOOT_HOST_CAP], *colon = strchr(p, ':');
            struct stat st;
            if (colon) *colon = 0;
            if (!*p) {
                /* XBIT-FIX30: PATH 空元素 = 当前目录
                 * (-C 目录, 无则 guest 根)。 */
                if (chdir_guest[0] == '/')
                    snprintf(cand, sizeof(cand), "%s/%s",
                             chdir_guest, progname);
                else if (chdir_guest[0])
                    snprintf(cand, sizeof(cand), "/%s/%s",
                             chdir_guest, progname);
                else
                    snprintf(cand, sizeof(cand), "/%s",
                             progname);
            }
            else if (p[0] == '/')
                snprintf(cand, sizeof(cand), "%s/%s", p,
                         progname);
            else if (chdir_guest[0] == '/')
                snprintf(cand, sizeof(cand), "%s/%s/%s",
                         chdir_guest, p, progname);
            else
                snprintf(cand, sizeof(cand), "/%s/%s", p,
                         progname);
            if (strlen(cand) < cap &&
                !uk_boot_guest_resolve(bi->rootfs, cand, host,
                                       sizeof(host)) &&
                !stat(host, &st) && S_ISREG(st.st_mode) &&
                (st.st_mode & 0444)) {
                snprintf(prog, cap, "%s", cand);
                if (cx) { /* XBIT-FIX31: 同上写回 */
                    snprintf(cx->ld_library_path,
                             sizeof(cx->ld_library_path), "%s",
                             ld_lib);
                    snprintf(cx->ld_preload,
                             sizeof(cx->ld_preload), "%s",
                             ld_pre);
                    cx->ld_library_set = ld_lib_set;
                    cx->ld_preload_set = ld_pre_set;
                    if (chdir_guest[0] == '/')
                        snprintf(cx->ld_cwd,
                                 sizeof(cx->ld_cwd), "%s",
                                 chdir_guest);
                    else if (chdir_guest[0])
                        snprintf(cx->ld_cwd,
                                 sizeof(cx->ld_cwd), "/%s",
                                 chdir_guest);
                    else
                        snprintf(cx->ld_cwd,
                                 sizeof(cx->ld_cwd), "/");
                }
                return 0;
            }
            if (!colon) break;
            p = colon + 1;
        } }
    uk_boot_set_code(bi, "interp-missing");
    snprintf(err, errcap,
             "rootfs-boot: env program %s not in rootfs "
             "(guest PATH search)", progname);
    return -1;
bad_arg:
    uk_boot_set_code(bi, "init-bad-shebang");
    snprintf(err, errcap,
             "rootfs-boot: bad env shebang argument %s "
             "in rootfs", arg);
    return -1;
too_long:
    uk_boot_set_code(bi, "path-too-long");
    snprintf(err, errcap,
             "rootfs-boot: env shebang argument too long "
             "in rootfs");
    return -1;
}

/* interp 链递归: guest_interp 须存在+可读; ELF 须真 parse
 * 且 needed 闭包过、自身 PT_INTERP 继续追; 脚本 (allow_script
 * 时) 追其 #! 解释器。深度 >4 或环报 interp-loop。 */
/* XBIT-FIX33/34: preload 阶段前置声明 (定义在
 * check_preload 后)。etc_only 只登记 /etc 条目 (env
 * 本体面), main_override 指定主程序面 (env 本体)。 */
static int uk_boot_preload_phase(uk_boot_info *bi,
                                 uk_boot_dep_ctx *cx,
                                 int register_only, int etc_only,
                                 const char *main_override,
                                 char *err, size_t errcap);
static int uk_boot_check_interp_chain(uk_boot_info *bi,
                                      uk_boot_dep_ctx *cx,
                                      const char *guest_interp,
                                      const char *shebang_arg,
                                      int allow_script, int is_main,
                                      int depth,
                                      char seen[][UK_BOOT_GUEST_CAP], int nseen,
                                      char *err, size_t errcap) {
    char host[UK_BOOT_HOST_CAP]; /* XBIT-FIX37 */
    struct stat st;
    uint8_t *ib = NULL; long in = -1;
    int i;
    for (i = 0; i < nseen; i++)
        if (!strcmp(seen[i], guest_interp)) {
            uk_boot_set_code(bi, "interp-loop");
            snprintf(err, errcap,
                     "rootfs-boot: interp chain loops at %s "
                     "in rootfs", guest_interp);
            return -1;
        }
    if (depth > 4 || nseen >= 8) {
        uk_boot_set_code(bi, "interp-loop");
        snprintf(err, errcap,
                 "rootfs-boot: interp chain too deep at %s "
                 "in rootfs", guest_interp);
        return -1;
    }
    snprintf(seen[nseen], sizeof(seen[nseen]), "%s", guest_interp);
    if (guest_interp[0] != '/' ||
        uk_boot_guest_resolve(bi->rootfs, guest_interp, host,
                              sizeof(host))) {
        uk_boot_set_code(bi, "interp-missing");
        snprintf(err, errcap,
                 "rootfs-boot: interp %s not in rootfs "
                 "(guest-root resolution)", guest_interp);
        return -1;
    }
    memset(&st, 0, sizeof(st));
    if (stat(host, &st) || !S_ISREG(st.st_mode) ||
        !(st.st_mode & 0444)) {
        uk_boot_set_code(bi, "interp-unreadable");
        snprintf(err, errcap,
                 "rootfs-boot: interp %s exists but "
                 "unreadable mode=%04o in rootfs", guest_interp,
                 (unsigned)(st.st_mode & 07777));
        return -1;
    }
    if (uk_boot_read_host(host, &ib, &in)) {
        uk_boot_set_code(bi, "interp-not-elf");
        snprintf(err, errcap,
                 "rootfs-boot: interp %s exists but not "
                 "a valid ELF loader in rootfs", guest_interp);
        return -1;
    }
    { uk_elf_info iinf;
      if (!uk_elf_info_parse(ib, (size_t)in, &iinf)) {
          int rc;
          if (is_main) /* XBIT-FIX32: exec 本体即主程序 */
              uk_boot_guest_origin(bi, guest_interp,
                                   cx->ld_origin,
                                   sizeof(cx->ld_origin));
          /* XBIT-FIX34: env 本体 exec 时 ld.so 已加载
           * /etc/ld.so.preload, 其直接条目 soname 满足
           * env 本体 needed (赋值 LD_PRELOAD 未解析、
           * 只作用于 prog, 不在此登记)。主程序面为
           * env 本体 (soname 搜索 RUNPATH/$ORIGIN 按 env)。 */
          rc = 0;
          if (shebang_arg && uk_boot_is_env(guest_interp))
              rc = uk_boot_preload_phase(bi, cx, 1, 1,
                                         guest_interp,
                                         err, errcap);
          if (!rc)
              rc = uk_boot_check_needed(bi, cx, guest_interp, ib,
                                        (size_t)in, 0, err, errcap);
          if (!rc && iinf.interp[0])
              rc = uk_boot_check_interp_chain(
                  bi, cx, iinf.interp, NULL, 0, 0, depth + 1,
                  seen,
                  nseen + 1, err, errcap);
          /* XBIT-FIX24: env 本体验过后追 prog 入链同查
           * (prog 可为 ELF/脚本); 无 prog 不追。 */
          if (!rc && shebang_arg && uk_boot_is_env(guest_interp)) {
              char prog[UK_BOOT_GUEST_CAP];
              int prc = uk_boot_env_prog(bi, cx, shebang_arg, prog,
                                         sizeof(prog), err,
                                         errcap);
              if (prc < 0) rc = -1;
              else if (prc == 0) {
                  /* XBIT-FIX33: env 赋值已解析且 prog 为
                   * ELF 时, prog 查 needed 前登记直接条目
                   * soname (赋值 preload 只作用于 prog
                   * exec, 不作用于 env 本体; prog 为脚本
                   * 时留待内层 env 点, 跨层 -u/-i 清除
                   * 口径 fix31 不变)。 */
                  { char phost2[UK_BOOT_HOST_CAP]; uint8_t *pb = NULL;
                    long pn = -1; uk_elf_info pinf;
                    /* XBIT-FIX34: env->prog 跨 exec, 已载
                     * 登记代递增 (env 已载不串 prog)。 */
                    cx->exec_gen++;
                    if (!uk_boot_guest_resolve(bi->rootfs, prog,
                                               phost2,
                                               sizeof(phost2)) &&
                        !uk_boot_read_host(phost2, &pb, &pn) &&
                        !uk_elf_info_parse(pb, (size_t)pn, &pinf))
                        rc = uk_boot_preload_phase(bi, cx, 1, 0,
                                                   NULL,
                                                   err, errcap);
                    free(pb); }
                  if (!rc)
                      rc = uk_boot_check_interp_chain(
                          bi, cx, prog, NULL, 1, 1, depth + 1,
                          seen,
                          nseen + 1, err, errcap);
              }
          }
          free(ib);
          return rc;
      } }
    if (allow_script && in >= 2 && ib[0] == '#' && ib[1] == '!') {
        char interp2[UK_BOOT_GUEST_CAP], arg2[UK_BOOT_GUEST_CAP];
        int prc = uk_boot_parse_shebang(ib, in, interp2,
                                        sizeof(interp2), arg2,
                                        sizeof(arg2));
        free(ib);
        if (prc) {
            uk_boot_set_code(bi, "interp-not-elf");
            snprintf(err, errcap,
                     "rootfs-boot: interp %s bad #! line "
                     "in rootfs", guest_interp);
            return -1;
        }
        return uk_boot_check_interp_chain(bi, cx, interp2, arg2,
                                          1, 1, depth + 1,
                                          seen, nseen + 1, err,
                                          errcap);
    }
    free(ib);
    uk_boot_set_code(bi, "interp-not-elf");
    snprintf(err, errcap,
             "rootfs-boot: interp %s exists but not "
             "a valid ELF loader in rootfs", guest_interp);
    return -1;
}

/* XBIT-FIX23: 主程序解析。脚本 init 沿 #! 链到最终 ELF
 * 才是 loader 眼中的主程序 (宿主实测 preload $ORIGIN 按
 * 其目录、中间脚本目录不算); ELF init 本体即主程序。
 * 链已由 check_interp_chain 校验, 此处解析失败回 -1
 * 调用面回落旧口径不假红。成功回 guest 路径 + 镜像。 */
static int uk_boot_main_elf(uk_boot_info *bi, const char *start,
                            char *main_guest, size_t cap,
                            uint8_t **out, long *outn) {
    char cur[UK_BOOT_GUEST_CAP];
    int depth;
    snprintf(cur, sizeof(cur), "%s", start);
    for (depth = 0; depth < 8; depth++) {
        char host[UK_BOOT_HOST_CAP];
        uint8_t *ib = NULL;
        long in = -1;
        uk_elf_info iinf;
        if (cur[0] != '/' ||
            uk_boot_guest_resolve(bi->rootfs, cur, host,
                                  sizeof(host)) ||
            uk_boot_read_host(host, &ib, &in))
            return -1;
        if (!uk_elf_info_parse(ib, (size_t)in, &iinf)) {
            snprintf(main_guest, cap, "%s", cur);
            *out = ib; *outn = in;
            return 0;
        }
        if (in >= 2 && ib[0] == '#' && ib[1] == '!') {
            char interp2[UK_BOOT_GUEST_CAP], arg2[UK_BOOT_GUEST_CAP];
            int prc = uk_boot_parse_shebang(ib, in, interp2,
                                            sizeof(interp2),
                                            arg2, sizeof(arg2));
            free(ib);
            if (prc) return -1;
            /* XBIT-FIX24: env 形主程序穿到 prog (无 prog
             * 时 env 本体即最终 ELF)。 */
            if (uk_boot_is_env(interp2)) {
                char prog[UK_BOOT_GUEST_CAP], ebuf[UK_BOOT_GUEST_CAP];
                int erc = uk_boot_env_prog(bi, NULL, arg2, prog,
                                           sizeof(prog), ebuf,
                                           sizeof(ebuf));
                if (erc < 0) return -1;
                if (erc == 0) {
                    if (strlen(prog) >= sizeof(cur)) return -1;
                    snprintf(cur, sizeof(cur), "%s", prog);
                    continue;
                }
            }
            if (strlen(interp2) >= sizeof(cur)) return -1;
            snprintf(cur, sizeof(cur), "%s", interp2);
            continue;
        }
        free(ib);
        return -1;
    }
    return -1;
}

/* XBIT-FIX16: /etc/ld.so.preload 作用域。fix15 登记作用域
 * 不含 preload: 符号只由 preload 库导出时假红
 * needed-symbol-missing, preload 库 DT_NEEDED 缺失不查
 * 假绿。宿主 ld.so 实测口径: preload 对象缺失/非 ELF/
 * 不可读只警告忽略续跑, 其 DT_NEEDED 缺失致命报错;
 * preload 导出入全局作用域可绑定未定义符号。以下条目
 * 存在+可读+真 ELF 即入闭包同查 (needed 传递/消费侧
 * 未定义/导出作用域登记), 缺失/非 ELF 忽略不假红。
 * 条目空白/冒号分隔, # 行注释; 无斜杠按 cache/ldconf/
 * 默认目录搜索 (guest LD_LIBRARY_PATH doctor 无环境面
 * 登记不看); 相对斜杠路径 cwd 未知按 guest 根相对登记。
 * 只读校验, 写/读/删保留。 */
static int uk_boot_check_preload(uk_boot_info *bi,
                                 uk_boot_dep_ctx *cx,
                                 const char *init_origin,
                                 const char *direct_list,
                                 int register_only, int etc_only,
                                 char *err, size_t errcap) {
    static const char *defdirs[] = {
        "/lib/aarch64-linux-gnu", "/usr/lib/aarch64-linux-gnu",
        "/lib", "/usr/lib", "/lib64", "/usr/lib64",
        "/usr/local/lib/aarch64-linux-gnu", "/usr/local/lib",
        NULL
    };
    char host[UK_BOOT_HOST_CAP];
    uint8_t *buf = NULL;
    long n = -1, i = 0;
    int ntok = 0;
    /* XBIT-FIX33: 条目先收集登记 soname 再查闭包, 使
     * 条目互满足 needed 与顺序无关 (宿主实测)。 */
    static char ecand[32][UK_BOOT_GUEST_CAP], ehost[32][UK_BOOT_HOST_CAP];
    int nentry = 0, ei;
    if (uk_boot_guest_resolve(bi->rootfs, "/etc/ld.so.preload",
                              host, sizeof(host)) ||
        uk_boot_read_host(host, &buf, &n)) {
        buf = NULL; n = 0; /* 缺失/不可读: loader 忽略 */
    }
    /* XBIT-FIX31: env 赋值 LD_PRELOAD 条目与
     * /etc/ld.so.preload 同面校验 (冒号/空白分隔同
     * 口径, 缺失忽略、needed 缺失致命)。XBIT-FIX34:
     * etc_only 面 (env 本体) 不合并赋值条目。 */
    if (!etc_only && cx->ld_preload_set && cx->ld_preload[0]) {
        long ln = (long)strlen(cx->ld_preload);
        uint8_t *nb = (uint8_t *)malloc((size_t)(ln + 1 + n + 1));
        if (!nb) { free(buf); return 0; }
        memcpy(nb, cx->ld_preload, (size_t)ln);
        nb[ln] = '\n';
        if (n > 0) memcpy(nb + ln + 1, buf, (size_t)n);
        nb[ln + 1 + n] = 0;
        free(buf); buf = nb; n = ln + 1 + n;
    }
    if (!buf) return 0;
    uk_boot_ldconf_load(bi, cx);
    while (i < n && ntok < 32) {
        char tok[UK_BOOT_GUEST_CAP], cand[UK_BOOT_GUEST_CAP] = "", phost[UK_BOOT_HOST_CAP] = "";
        long j = 0;
        int found = 0, k;
        while (i < n && (buf[i] == ' ' || buf[i] == '\t' ||
                         buf[i] == '\n' || buf[i] == '\r' ||
                         buf[i] == ':'))
            i++;
        if (i >= n) break;
        if (buf[i] == '#') {
            while (i < n && buf[i] != '\n') i++;
            continue;
        }
        while (i < n && buf[i] != ' ' && buf[i] != '\t' &&
               buf[i] != '\n' && buf[i] != '\r' && buf[i] != ':') {
            if (j < (long)sizeof(tok) - 1) tok[j++] = (char)buf[i];
            i++;
        }
        tok[j] = 0;
        if (!tok[0]) continue;
        ntok++;
        if (strchr(tok, '/')) {
            /* XBIT-FIX19: preload 斜杠条目含 $ 时做 DST
             * 展开 ($ORIGIN 按主程序目录, 宿主 LD_PRELOAD
             * 实测; 旧面字面找不到警告忽略假绿)。
             * XBIT-FIX20: 未知 DST 字面保留直开 (宿主实测
             * /${FOO}/x 真加载, 旧面展开失败忽略假绿);
             * 无斜杠条目不展开按字面搜索 (宿主实测
             * ${ORIGIN}.so 不展开, 与 needed 不对称)。 */
            if (strchr(tok, '$'))
                found = !uk_boot_expand_dir(tok, init_origin,
                                            cand, sizeof(cand)) &&
                        !uk_boot_needed_try(bi, cand, phost,
                                            sizeof(phost));
            else if (snprintf(cand, sizeof(cand), "%s%s%s",
                              tok[0] == '/' ? "" :
                              (cx->ld_cwd[0] &&
                               strcmp(cx->ld_cwd, "/")
                                   ? cx->ld_cwd : ""),
                              tok[0] == '/' ? "" : "/", tok) <
                     (int)sizeof(cand))
                found = !uk_boot_needed_try(bi, cand, phost,
                                            sizeof(phost));
        } else {
            /* XBIT-FIX23: preload soname 为主程序直依赖:
             * 主程序 RUNPATH 直搜生效 (宿主实测, 旧面只经
             * RPATH 祖先栈致 RUNPATH 面坏 preload 被忽略
             * 假绿), 但 RUNPATH 不入祖先栈、不传递给
             * preload 库自身依赖; 无 RUNPATH 时 RPATH 经
             * 祖先栈直搜+传递 (check_interp 压入)。 */
            /* XBIT-FIX31: LD_LIBRARY_PATH 入 preload
             * soname 搜索序 (RUNPATH 面 LD 先, RPATH 面
             * RPATH 链先, 同 needed 口径)。 */
            if (direct_list[0] && cx->ld_library_set)
                found = uk_boot_try_dir_list_cwd(
                    bi, cx->ld_library_path, init_origin,
                    cx->ld_cwd, tok, cand, sizeof(cand),
                    phost, sizeof(phost));
            if (!found)
                found = uk_boot_try_dir_list_cwd(
                    bi, direct_list, init_origin, cx->ld_cwd,
                    tok, cand, sizeof(cand), phost,
                    sizeof(phost));
            for (k = cx->nrpath - 1; k >= 0 && !found; k--)
                found = uk_boot_try_dir_list_cwd(
                    bi, cx->rpath_stack[k], cx->rpath_origin[k],
                    cx->ld_cwd, tok, cand, sizeof(cand), phost,
                    sizeof(phost));
            if (!found && !direct_list[0] &&
                cx->ld_library_set)
                found = uk_boot_try_dir_list_cwd(
                    bi, cx->ld_library_path, init_origin,
                    cx->ld_cwd, tok, cand, sizeof(cand),
                    phost, sizeof(phost));
            if (!found) {
                uk_boot_ldcache_load(bi, cx);
                found = uk_boot_ldcache_try(bi, cx, tok, cand,
                                            sizeof(cand), phost,
                                            sizeof(phost));
            }
            for (k = 0; k < cx->nldconf && !found; k++) {
                char dir[UK_BOOT_GUEST_CAP];
                if (uk_boot_expand_dir(cx->ldconf[k], "/",
                                       dir, sizeof(dir)) ||
                    snprintf(cand, sizeof(cand), "%s/%s", dir,
                             tok) >= (int)sizeof(cand))
                    continue;
                found = !uk_boot_needed_try(bi, cand, phost,
                                            sizeof(phost));
            }
            for (k = 0; defdirs[k] && !found; k++) {
                if (snprintf(cand, sizeof(cand), "%s/%s",
                             defdirs[k], tok) >=
                    (int)sizeof(cand))
                    continue;
                found = !uk_boot_needed_try(bi, cand, phost,
                                            sizeof(phost));
            }
        }
        if (!found) continue; /* 缺失: 警告忽略 */
        if (nentry < 32) {
            snprintf(ecand[nentry], sizeof(ecand[0]), "%s", cand);
            snprintf(ehost[nentry], sizeof(ehost[0]), "%s", phost);
            nentry++;
        }
    }
    /* XBIT-FIX33/34 第一遍: 直接条目 soname 登记 (可读
     * 真 ELF 才登记, kind0; etc_only 登记 etc_early)。 */
    for (ei = 0; ei < nentry; ei++) {
        struct stat st; uint8_t *ib = NULL; long in = -1;
        uk_elf_info iinf; char soname[UK_BOOT_NAME_CAP]; /* XBIT-FIX38 */
        if (stat(ehost[ei], &st) || !(st.st_mode & 0444))
            continue;
        if (uk_boot_read_host(ehost[ei], &ib, &in) ||
            uk_elf_info_parse(ib, (size_t)in, &iinf) ||
            uk_boot_elf_soname(ib, (size_t)in, soname,
                               sizeof(soname))) {
            free(ib);
            continue;
        }
        free(ib);
        uk_boot_loaded_register(cx, soname, ecand[ei],
                                ehost[ei], 0, etc_only, 0, 0);
    }
    /* XBIT-FIX33: 登记-only 面闭包留末尾全查 (跨 env 层
     * -u/-i 清除与 LD 赋值层序不被提前闭包破坏, fix31
     * 口径)。XBIT-FIX34: 登记面预收集 preload 传递依赖
     * 已载 soname (kind1, 只满足更深层 needed, 宿主
     * 实测 preload 传递满足 prog->liba->libfoo 而不
     * 满足 prog 直接 needed): 条目 needed 闭包试查,
     * 失败不作数 (末尾全查定罪), visited/scope/undef
     * 计数快照恢复不污染正式面。 */
    if (register_only) {
        for (ei = 0; ei < nentry; ei++) {
            struct stat st; uint8_t *ib = NULL; long in = -1;
            uk_elf_info iinf;
            int sv_visited = cx->nvisited, sv_scope = cx->nscope;
            int sv_undef = cx->nundef, sv_rpath = cx->nrpath;
            int sv_overflow = cx->undef_overflow;
            char sv_code[32];
            snprintf(sv_code, sizeof(sv_code), "%s",
                     bi->reason_code);
            if (stat(ehost[ei], &st) || !(st.st_mode & 0444))
                continue;
            if (uk_boot_read_host(ehost[ei], &ib, &in) ||
                uk_elf_info_parse(ib, (size_t)in, &iinf)) {
                free(ib);
                continue;
            }
            /* XBIT-FIX35: 试查按条目序标活动条目, 传递
             * provider 登记引入序/深度。 */
            cx->preload_entry = ei + 1;
            (void)uk_boot_check_needed(bi, cx, ecand[ei], ib,
                                       (size_t)in, 0, err,
                                       errcap);
            cx->preload_entry = 0;
            free(ib);
            cx->nvisited = sv_visited;
            cx->nscope = sv_scope;
            cx->nundef = sv_undef;
            cx->nrpath = sv_rpath;
            cx->undef_overflow = sv_overflow;
            snprintf(bi->reason_code, sizeof(bi->reason_code),
                     "%s", sv_code);
            if (errcap) err[0] = 0;
        }
        free(buf);
        return 0;
    }
    /* 第二遍: 条目闭包同查 (口径同旧面)。 */
    for (ei = 0; ei < nentry; ei++) {
        struct stat st; uint8_t *ib = NULL; long in = -1;
        uk_elf_info iinf; int seen = 0, rc, k;
        const char *cand = ecand[ei], *phost = ehost[ei];
        if (stat(phost, &st) || !(st.st_mode & 0444))
            continue; /* 不可读: 警告忽略 */
        if (uk_boot_read_host(phost, &ib, &in) ||
            uk_elf_info_parse(ib, (size_t)in, &iinf)) {
            free(ib);
            continue; /* 非 ELF: 警告忽略 */
        }
        for (k = 0; k < cx->nvisited; k++)
            if (!strcmp(cx->visited[k], phost)) seen = 1;
        if (seen) { free(ib); continue; }
        if (cx->nvisited >= UK_BOOT_MAX_VISITED) {
            free(ib); free(buf);
            uk_boot_set_code(bi, "needed-missing");
            snprintf(err, errcap,
                     "rootfs-boot: preload closure too large "
                     "at %s", cand);
            return -1;
        }
        snprintf(cx->visited[cx->nvisited++], UK_BOOT_HOST_CAP, "%s",
                 phost);
        /* XBIT-FIX35: 末尾全查同按条目序。 */
        cx->preload_entry = ei + 1;
        rc = uk_boot_check_needed(bi, cx, cand, ib,
                                  (size_t)in, 0, err, errcap);
        cx->preload_entry = 0;
        free(ib);
        if (rc) { free(buf); return -1; }
    }
    free(buf);
    return 0;
}

/* XBIT-FIX16/23/33: preload 阶段。主程序 = ELF init 本体
 * 或脚本链最终 ELF (uk_boot_main_elf); preload $ORIGIN 按
 * 主程序目录, soname 直搜主程序 RUNPATH, 无 RUNPATH 时
 * 有效 RPATH 入祖先栈直搜+传递给 preload 依赖。FIX33
 * 前置到 needed 校验之前跑 (直接条目 soname 登记满足
 * needed), 可重入: 已访条目闭包跳过、soname 登记去重。
 * 主程序解析失败时跳过, 由 interp 链报 interp-missing。 */
static int uk_boot_preload_phase(uk_boot_info *bi,
                                 uk_boot_dep_ctx *cx,
                                 int register_only, int etc_only,
                                 const char *main_override,
                                 char *err, size_t errcap) {
    int pushed = 0, rc;
    char porg[UK_BOOT_GUEST_CAP], direct[UK_BOOT_GUEST_CAP] = "", main_guest[UK_BOOT_GUEST_CAP];
    uint8_t *mbuf = NULL;
    long mn = -1;
    /* XBIT-FIX34: main_override 指定主程序面 (env 本体
     * /etc 登记按 env 的 RUNPATH/$ORIGIN 搜索条目)。 */
    if (main_override) {
        char mhost[UK_BOOT_HOST_CAP];
        if (strlen(main_override) >= sizeof(main_guest) ||
            uk_boot_guest_resolve(bi->rootfs, main_override,
                                  mhost, sizeof(mhost)) ||
            uk_boot_read_host(mhost, &mbuf, &mn))
            return 0;
        snprintf(main_guest, sizeof(main_guest), "%s",
                 main_override);
    } else if (uk_boot_main_elf(bi, bi->init, main_guest,
                                sizeof(main_guest), &mbuf, &mn))
        return 0;
    { /* XBIT-FIX39: need0/vn0 堆分配同 check_needed 口径。 */
      char (*need0)[UK_BOOT_NEEDED_CAP] =
          malloc(sizeof(*need0) * UK_BOOT_MAX_NEEDED);
      uk_boot_verneed *vn0 =
          malloc(sizeof(*vn0) * UK_BOOT_MAX_VERNEED);
      char rp0[UK_BOOT_GUEST_CAP], run0[UK_BOOT_GUEST_CAP];
      int nvn0 = 0;
      uk_boot_guest_origin(bi, main_guest, porg, sizeof(porg));
      if (need0 && vn0 &&
          uk_boot_elf_deps(mbuf, (size_t)mn, need0,
                           UK_BOOT_MAX_NEEDED, rp0, sizeof(rp0),
                           run0, sizeof(run0), vn0,
                           UK_BOOT_MAX_VERNEED, &nvn0) >= 0) {
          if (run0[0])
              snprintf(direct, sizeof(direct), "%s", run0);
          else
              pushed = uk_boot_rpath_push(cx, rp0, porg);
      }
      free(need0); free(vn0); }
    rc = uk_boot_check_preload(bi, cx, porg, direct,
                               register_only, etc_only,
                               err, errcap);
    if (pushed) cx->nrpath--;
    free(mbuf);
    return rc;
}

/* 校验 init 镜像: ELF 的 PT_INTERP 或 #! 解释器必须在 guest
 * root 内存在 (按 guest root 解析, 不落宿主路径)。 */
static int uk_boot_check_interp(uk_boot_info *bi, const char *init_host,
                                char *err, size_t errcap) {
    FILE *f = fopen(init_host, "rb");
    uint8_t *buf;
    long n;
    int init_is_elf = 0;
    char init_arg[UK_BOOT_GUEST_CAP] = ""; /* XBIT-FIX24/37 */
    bi->interp[0] = 0;
    if (!f) {
        uk_boot_set_code(bi, "init-unreadable");
        snprintf(err, errcap, "rootfs-boot: init %s unreadable",
                 bi->init);
        return -1;
    }
    fseek(f, 0, SEEK_END); n = ftell(f); fseek(f, 0, SEEK_SET);
    if (n <= 0 || n > (64L << 20)) {
        fclose(f);
        uk_boot_set_code(bi, n > (64L << 20) ? "init-too-large"
                                             : "init-not-elf");
        snprintf(err, errcap, "rootfs-boot: init %s bad size %ld",
                 bi->init, n);
        return -1;
    }
    buf = (uint8_t *)malloc((size_t)n);
    if (!buf || fread(buf, 1, (size_t)n, f) != (size_t)n) {
        free(buf); fclose(f);
        uk_boot_set_code(bi, "init-unreadable");
        snprintf(err, errcap, "rootfs-boot: init %s read failed",
                 bi->init);
        return -1;
    }
    fclose(f);
    if (n >= 4 && !memcmp(buf, "\177ELF", 4)) {
        uk_elf_info inf;
        init_is_elf = 1;
        if (uk_elf_info_parse(buf, (size_t)n, &inf)) {
            free(buf);
            uk_boot_set_code(bi, "init-not-elf");
            snprintf(err, errcap,
                     "rootfs-boot: init %s malformed ELF", bi->init);
            return -1;
        }
        snprintf(bi->interp, sizeof(bi->interp), "%s", inf.interp);
    } else if (n >= 2 && buf[0] == '#' && buf[1] == '!') {
        char interp2[UK_BOOT_GUEST_CAP];
        if (uk_boot_parse_shebang(buf, n, interp2,
                                  sizeof(interp2), init_arg,
                                  sizeof(init_arg)) ||
            strlen(interp2) >= sizeof(bi->interp)) {
            /* XBIT-FIX4: 空 #! 无解释器, exec 必失败 */
            free(buf);
            uk_boot_set_code(bi, "init-bad-shebang");
            snprintf(err, errcap,
                     "rootfs-boot: init %s bad #! line "
                     "(no interpreter)", bi->init);
            return -1;
        }
        snprintf(bi->interp, sizeof(bi->interp), "%s", interp2);
    } else {
        free(buf);
        uk_boot_set_code(bi, "init-not-elf");
        snprintf(err, errcap,
                 "rootfs-boot: init %s not ELF or #! script",
                 bi->init);
        return -1;
    }
    /* XBIT-FIX5: interp 链递归 + init DT_NEEDED 闭包 (见上
     * uk_boot_check_interp_chain/uk_boot_check_needed)。ELF
     * init 的 PT_INTERP 须真 ELF 链; 脚本 init 可脚本链;
     * 静态 init 无 interp 时 needed 闭包照查。 */
    { uk_boot_dep_ctx *cx = (uk_boot_dep_ctx *)calloc(1, sizeof(*cx));
      char seen[8][UK_BOOT_GUEST_CAP];
      int rc = 0;
      if (!cx) {
          free(buf);
          uk_boot_set_code(bi, "validate-failed");
          snprintf(err, errcap, "rootfs-boot: out of memory");
          return -1;
      }
      snprintf(seen[0], sizeof(seen[0]), "%s", bi->init);
      /* XBIT-FIX33: preload 阶段前置登记直接条目 soname,
       * 使其满足 interp/init needed (宿主实测); env 形
       * shebang 赋值未解析前不前置, 由链内 env 点在 prog
       * 前跑 (赋值 preload 不作用于 env 本体)。静态 init
       * 无 loader 不适用。 */
      if (bi->interp[0] &&
          (init_is_elf || !uk_boot_is_env(bi->interp)))
          rc = uk_boot_preload_phase(bi, cx, 1, 0, NULL,
                                     err, errcap);
      if (!rc && bi->interp[0])
          rc = uk_boot_check_interp_chain(bi, cx, bi->interp,
                                          init_arg,
                                          !init_is_elf, !init_is_elf,
                                          0, seen, 1,
                                          err, errcap);
      if (!rc && init_is_elf) {
          /* XBIT-FIX32: ELF init 本体即主程序。 */
          uk_boot_guest_origin(bi, bi->init, cx->ld_origin,
                               sizeof(cx->ld_origin));
          rc = uk_boot_check_needed(bi, cx, bi->init, buf,
                                    (size_t)n, 0, err, errcap);
      }
      /* XBIT-FIX16/33: preload 阶段末尾幂等复跑 (env 赋值
       * 面与导出作用域登记兜底; 已访闭包跳过)。 */
      if (!rc && bi->interp[0])
          rc = uk_boot_preload_phase(bi, cx, 0, 0, NULL,
                                     err, errcap);
      /* XBIT-FIX11: 闭包作用域未定义符号导出对账。 */
      if (!rc)
          rc = uk_boot_check_undef_scope(bi, cx, err, errcap);
      free(cx->ldcache); /* XBIT-FIX10 */
      free(cx);
      free(buf);
      return rc ? -1 : 0; }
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
            uk_boot_set_code(bi, "no-rootfs");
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
        /* XBIT-FIX4: 失败行带尝试路径 (doctor 不再只见
         * rootfs=-), 过长尝试路径如实 path-too-long。 */
        if (strlen(cand) < sizeof(bi->rootfs)) {
            snprintf(bi->rootfs, sizeof(bi->rootfs), "%s", cand);
            uk_boot_set_code(bi, "not-directory");
        } else
            uk_boot_set_code(bi, "path-too-long");
        snprintf(err, errcap, "rootfs-boot: %s is not a directory",
                 cand);
        free(rp);
        return -1;
    }
    if (strlen(rp) >= sizeof(bi->rootfs)) {
        uk_boot_set_code(bi, "path-too-long");
        snprintf(err, errcap, "rootfs-boot: rootfs path too long");
        free(rp);
        return -1;
    }
    snprintf(bi->rootfs, sizeof(bi->rootfs), "%s", rp);
    free(rp);
    if (uk_boot_is_private(bi->rootfs)) {
        uk_boot_set_code(bi, "app-private");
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
    /* ROOTFS-BOOT-XBIT-FIX: 公共存储 FUSE x 位不可靠
     * (真机 /bin/sh 0660), 公有面 init 以可读 ELF/#! 解析
     * 为准 (uk_boot_check_interp 真解析), 不以 x 位误判
     * no init; 非公有面无 x 位仍拒。诊断区分存在无 x 位/
     * 存在坏镜像/真缺失; 来源 source+origin 登记, 失败
     * 不静默切 app 私有 Ubuntu。 */
    { int public_origin = uk_host_public(bi->rootfs);
      char diag[2048] = ""; /* XBIT-FIX38: 长名诊断不截断 */
      char diag_code[32] = "";
      if (init_override && *init_override) {
        char host[UK_BOOT_HOST_CAP];
        if (init_override[0] != '/' ||
            strlen(init_override) >= sizeof(bi->init) ||
            uk_boot_guest_resolve(bi->rootfs, init_override,
                                  host, sizeof(host)) ||
            stat(host, &st)) {
            uk_boot_set_code(bi, "init-missing");
            snprintf(err, errcap,
                     "rootfs-boot: --boot-init %s missing in "
                     "rootfs %s origin=%s (not falling back to "
                     "app-private rootfs)", init_override,
                     bi->rootfs,
                     public_origin ? "public" : "nonpublic");
            return -1;
        }
        bi->init_mode = (unsigned)(st.st_mode & 07777);
        bi->init_xbit = (st.st_mode & 0111) ? 1 : 0;
        if (!S_ISREG(st.st_mode)) {
            uk_boot_set_code(bi, "init-not-regular");
            snprintf(err, errcap,
                     "rootfs-boot: --boot-init %s exists "
                     "mode=%04o reason=init-not-regular in %s "
                     "(not falling back to app-private rootfs)",
                     init_override, bi->init_mode, bi->rootfs);
            return -1;
        }
        /* XBIT-FIX4: init 只存在不够——不可读 (0000/0111)
         * loader 读不了镜像, 公有面同样不假绿 (0660 照常
         * 过, mode 位判定不靠宿主 root 身份)。 */
        if (!(st.st_mode & 0444)) {
            uk_boot_set_code(bi, "init-unreadable");
            snprintf(err, errcap,
                     "rootfs-boot: --boot-init %s exists "
                     "mode=%04o reason=init-unreadable in %s "
                     "(not falling back to app-private rootfs)",
                     init_override, bi->init_mode, bi->rootfs);
            return -1;
        }
        if (!bi->init_xbit && !public_origin) {
            uk_boot_set_code(bi, "init-no-xbit");
            snprintf(err, errcap,
                     "rootfs-boot: --boot-init %s exists "
                     "mode=%04o reason=no-xbit-nonpublic in %s "
                     "(not falling back to app-private rootfs)",
                     init_override, bi->init_mode, bi->rootfs);
            return -1;
        }
        snprintf(bi->init, sizeof(bi->init), "%s", init_override);
        if (uk_boot_check_interp(bi, host, err, errcap)) {
            char why[2048]; /* XBIT-FIX38 */
            snprintf(why, sizeof(why), "%s", err);
            /* 逐点码已登记, reason token 与 code 同值。 */
            snprintf(err, errcap,
                     "rootfs-boot: --boot-init %s exists "
                     "mode=%04o reason=%s (%s)",
                     init_override, bi->init_mode,
                     bi->reason_code[0] ? bi->reason_code
                                        : "validate-failed",
                     why);
            return -1;
        }
        return 0;
      }
      for (i = 0; init_cands[i]; i++) {
        char host[UK_BOOT_HOST_CAP];
        if (uk_boot_guest_resolve(bi->rootfs, init_cands[i],
                                  host, sizeof(host)) ||
            stat(host, &st) || !S_ISREG(st.st_mode))
            continue; /* 真缺失, 下一候选 */
        if (!(st.st_mode & 0444)) {
            if (!diag[0]) {
                snprintf(diag, sizeof(diag),
                         "%s exists mode=%04o "
                         "reason=init-unreadable",
                         init_cands[i],
                         (unsigned)(st.st_mode & 07777));
                snprintf(diag_code, sizeof(diag_code),
                         "init-unreadable");
            }
            continue;
        }
        if (!(st.st_mode & 0111) && !public_origin) {
            if (!diag[0]) {
                snprintf(diag, sizeof(diag),
                         "%s exists mode=%04o "
                         "reason=no-xbit-nonpublic",
                         init_cands[i],
                         (unsigned)(st.st_mode & 07777));
                snprintf(diag_code, sizeof(diag_code),
                         "init-no-xbit");
            }
            continue;
        }
        snprintf(bi->init, sizeof(bi->init), "%s", init_cands[i]);
        bi->init_mode = (unsigned)(st.st_mode & 07777);
        bi->init_xbit = (st.st_mode & 0111) ? 1 : 0;
        if (!uk_boot_check_interp(bi, host, err, errcap))
            return 0;
        if (!diag[0]) {
            snprintf(diag, sizeof(diag),
                     "%s exists mode=%04o reason=%s (%s)",
                     init_cands[i], bi->init_mode,
                     bi->reason_code[0] ? bi->reason_code
                                        : "validate-failed",
                     err);
            snprintf(diag_code, sizeof(diag_code), "%s",
                     bi->reason_code[0] ? bi->reason_code
                                        : "validate-failed");
        }
        bi->init[0] = 0; /* 坏候选不挡后续候选 */
      }
      uk_boot_set_code(bi, diag_code[0] ? diag_code
                                        : "init-missing");
      snprintf(err, errcap,
               "rootfs-boot: no init in %s origin=%s (tried "
               "/sbin/ukinit, /bin/uksh, /sbin/init, /bin/sh, "
               "/bin/bash, systemd); %s; not falling back to "
               "app-private rootfs", bi->rootfs,
               public_origin ? "public" : "nonpublic",
               diag[0] ? diag : "all candidates missing");
      return -1;
    }
}

/* linux_kernel phase31: tmpfs 型占位同 phase30 bind 口径
 * (phase30 候选 4)。旧面 uk_boot_add_mount/automount tmpfs
 * 无条件建 memfs 占位目录且不盖身份: 挂载点下层为普通
 * 文件时占位永久遮下层 (umount 回落后 cat 仍空, 下层
 * 内容不可达), automount tmpfs 同形。现 probe+placeholder
 * 前置声明复用 (定义见 phase30 段): 下层已有不建占位,
 * 既有/新建占位盖 below=本挂载内容身份 (live 不可见,
 * 挂载点目录性走挂载表/枚举合成; pending/摘挂回落后
 * 可见), 内容身份 mnt_id=seq 固定不随 automount 触发
 * seq 重发失效 (内容条目盖章同源)。 */
static int32_t uk_boot_bind_probe(uk_kernel *k, const char *guest,
                                  int *lower_out);
static void uk_boot_bind_placeholder(uk_kernel *k, int mi,
                                     const char *guest,
                                     int src_is_dir,
                                     int32_t fi, int lower);

/* boot 挂载登记 (phase3 时序): guest 内核挂载表条目 +
 * memfs 挂载点目录。合成面 (proc/sys) 由 guest 内核生成,
 * is_tmpfs 模型不 bind 宿主目录 (不写穿 lower/不泄宿主路径);
 * /sys readonly 标记入表 (/proc/mounts ro 行), /run tmpfs,
 * cgroup2 委托挂载点。表满响亮失败不假成功。 */
static int uk_boot_add_mount_ex(uk_kernel *k, const char *guest,
                                const char *fstype, int readonly,
                                int fstab_tmpfs) {
    int i, lower = 0;
    int32_t fi = -1;
    for (i = 0; i < UK_NMOUNT; i++)
        if (k->mounts[i].used &&
            !strcmp(k->mounts[i].guest, guest))
            return 0; /* 已登记不重复 */
    for (i = 0; i < UK_NMOUNT; i++)
        if (!k->mounts[i].used) break;
    if (i >= UK_NMOUNT) return -1;
    /* phase31: 仅 fstab tmpfs 走占位 below 口径; 合成挂载
     * (/proc//sys//dev//run/devpts/shm) 占位目录是合成面
     * 载体 (tty/dev 节点面依赖), 盖 below/不建占位致会话
     * cat 被 SIGTTIN 停 (实测), 维持旧占位不盖身份。 */
    if (fstab_tmpfs) fi = uk_boot_bind_probe(k, guest, &lower);
    memset(&k->mounts[i], 0, sizeof(uk_mount));
    k->mounts[i].used = 1;
    k->mounts[i].seq = ++k->mount_gen_ctr; /* guest phase18 */
    if (fstab_tmpfs) k->mounts[i].mnt_id = k->mounts[i].seq;
    k->mounts[i].readonly = readonly;
    k->mounts[i].is_tmpfs = 1;
    snprintf(k->mounts[i].guest, sizeof(k->mounts[i].guest),
             "%s", guest);
    /* linux_kernel phase35: boot 挂载创建时 abs 快照
     * (启动期/合成/fstab tmpfs 同面, 空回落 guest 致
     * chroot 后根外 abs 身份错位)。 */
    uk_abs_from_view(k, guest, k->mounts[i].guest_abs,
                     sizeof(k->mounts[i].guest_abs));
    snprintf(k->mounts[i].fstype, sizeof(k->mounts[i].fstype),
             "%s", fstype);
    if (fstab_tmpfs) {
        uk_boot_bind_placeholder(k, i, guest, 1, fi, lower);
        return 0;
    }
    fi = uk_init_memfs_file(k, guest, 0);
    if (fi >= 0 && (k->files[fi].mode & 0170000u) != 0040000u &&
        k->files[fi].len == 0)
        k->files[fi].mode = 0040755u;
    return 0;
}
static int uk_boot_add_mount(uk_kernel *k, const char *guest,
                             const char *fstype, int readonly) {
    return uk_boot_add_mount_ex(k, guest, fstype, readonly, 0);
}

/* linux_kernel phase30: fstab bind 占位 shadow 身份
 * (phase29 候选 4)。旧面挂载点无条件建 memfs 占位且不
 * 盖身份: bind 文件 cat 恒空 (占位遮宿主源, mounts 表
 * 却报已挂)。现同 phase29 guest bind 口径: 占位盖
 * below=本挂载内容身份, 挂载 live 时不可见走宿主源树,
 * 子 ns umount 墓碑/automount pending 时可见; 下层已有
 * 文件/目录不建占位 (摘挂回落下层原内容, shadow_created
 * 记无占位); 无下层才建空占位。probe 须在挂载入表前
 * (入表后 host 解析命中源本身判不出下层); 内容身份
 * mnt_id=seq 固定, automount 触发 seq 重发不失效。 */
static int32_t uk_boot_bind_probe(uk_kernel *k, const char *guest,
                                  int *lower_out) {
    char mp[UK_PATH_CAP], host[1024];
    uk_memfs_path(k, guest, mp, sizeof(mp));
    /* lk31: probe 只判下层, 不得触发父 automount (嵌套
     * inner 登记探下层曾把 outer 提前真挂, mounts 首列
     * 即现) 亦不扫掠 idle。 */
    k->no_auto_trigger++;
    *lower_out = uk_host_resolve(k, guest, host, sizeof(host),
                                 0) == 0;
    k->no_auto_trigger--;
    return uk_file_find(k, mp);
}
static void uk_boot_bind_placeholder(uk_kernel *k, int mi,
                                     const char *guest,
                                     int src_is_dir,
                                     int32_t fi, int lower) {
    uint32_t mid = uk_mount_content_id(&k->mounts[mi]);
    if (fi < 0 && lower) {
        k->mounts[mi].shadow_created = 1;
        return;
    }
    if (fi < 0) fi = uk_init_memfs_file(k, guest, 0);
    if (fi < 0) return;
    if (src_is_dir &&
        (k->files[fi].mode & 0170000u) != 0040000u &&
        k->files[fi].len == 0)
        k->files[fi].mode = 0040755u;
    k->mounts[mi].shadow_valid = 1;
    k->mounts[mi].bind_below_prev = k->files[fi].mnt_below_id;
    k->files[fi].mnt_below_id = mid;
}

/* init-boot phase7: fstab bind 挂载登记。源为 rootfs 内 guest
 * 路径, host_src 为其解析后宿主路径; is_tmpfs=0 + host 树
 * 使 uk_host_resolve 最长前缀真映射源树 (读挂载点即读源,
 * 写经同一树回源, 同 bind 语义), /proc/mounts 首字段 bind
 * 不泄宿主源路径。源为文件时挂载点不强制目录形态。 */
static int uk_boot_add_bind_mount(uk_kernel *k, const char *guest,
                                  const char *host_src,
                                  int readonly, int src_is_dir) {
    int i, lower = 0;
    int32_t fi;
    for (i = 0; i < UK_NMOUNT; i++)
        if (k->mounts[i].used &&
            !strcmp(k->mounts[i].guest, guest))
            return 0;
    for (i = 0; i < UK_NMOUNT; i++)
        if (!k->mounts[i].used) break;
    if (i >= UK_NMOUNT) return -1;
    fi = uk_boot_bind_probe(k, guest, &lower);
    memset(&k->mounts[i], 0, sizeof(uk_mount));
    k->mounts[i].used = 1;
    k->mounts[i].seq = ++k->mount_gen_ctr;
    k->mounts[i].mnt_id = k->mounts[i].seq; /* phase30 */
    k->mounts[i].readonly = readonly;
    k->mounts[i].is_tmpfs = 0;
    snprintf(k->mounts[i].guest, sizeof(k->mounts[i].guest),
             "%s", guest);
    uk_abs_from_view(k, guest, k->mounts[i].guest_abs,
                     sizeof(k->mounts[i].guest_abs)); /* phase35 */
    snprintf(k->mounts[i].host, sizeof(k->mounts[i].host),
             "%s", host_src);
    snprintf(k->mounts[i].fstype, sizeof(k->mounts[i].fstype),
             "none");
    uk_boot_bind_placeholder(k, i, guest, src_is_dir, fi, lower);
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
    int i, lower = 0;
    int32_t fi = -1;
    for (i = 0; i < UK_NMOUNT; i++)
        if (k->mounts[i].used &&
            !strcmp(k->mounts[i].guest, guest))
            return 0;
    for (i = 0; i < UK_NMOUNT; i++)
        if (!k->mounts[i].used) break;
    if (i >= UK_NMOUNT) return -1;
    fi = uk_boot_bind_probe(k, guest, &lower); /* phase31 tmpfs 同探 */
    memset(&k->mounts[i], 0, sizeof(uk_mount));
    k->mounts[i].used = 1;
    k->mounts[i].automount = 1;
    k->mounts[i].auto_idle_ns = idle_ns;
    k->mounts[i].seq = ++k->mount_gen_ctr;
    /* phase30 bind 固定身份 (占位 below 须命中 live 挂载);
     * phase31 automount tmpfs 不固定: 内容身份随触发 seq
     * 重发, idle 卸载再触发旧内容不可见 (phase9 内容随
     * 卸载丢口径), 占位 below 为登记 seq, pending 可见。 */
    if (host_src) k->mounts[i].mnt_id = k->mounts[i].seq;
    k->mounts[i].readonly = readonly;
    k->mounts[i].is_tmpfs = host_src ? 0 : 1;
    snprintf(k->mounts[i].guest, sizeof(k->mounts[i].guest),
             "%s", guest);
    uk_abs_from_view(k, guest, k->mounts[i].guest_abs,
                     sizeof(k->mounts[i].guest_abs)); /* phase35 */
    if (host_src)
        snprintf(k->mounts[i].host, sizeof(k->mounts[i].host),
                 "%s", host_src);
    snprintf(k->mounts[i].fstype, sizeof(k->mounts[i].fstype),
             "%s", host_src ? "none" : fstype);
    /* phase30 bind / phase31 tmpfs: 占位盖 below 身份
     * (pending 时可见、触发 live 后不可见, seq 重发
     * mnt_id 不变; 下层已有不建占位回落下层) */
    uk_boot_bind_placeholder(k, i, guest,
                             host_src ? src_is_dir : 1, fi, lower);
    return 0;
}

/* boot-chain e2e phase6 (journal boot-id 分隔/上一 boot
 * 裁决): phase5 journal 跨重启累积但无 boot 分隔, 上一
 * boot 裁决须翻 journal。现首行 (seq=1) 前扫 journal 末条
 * complete 取 prev_result/prev_degraded_stages, 写
 * stage=boot-id 分隔行 (仅 journal, /run seq 不变;
 * boot_id 与 guest /proc/sys/kernel/random/boot_id 同源
 * uk_sysctl_defaults, boots=既有 boot-id/complete 计数
 * 大者+1, 旧 journal 无分隔行按 complete 计, journal 被
 * 删计数诚实重置, 轮转后为保留尾部内下界), complete 行
 * 同带 boot_id/boots/prev_*。prev 仅登记不阻断, 只放行。 */
static char uk_bc6_boot_id[37];
static char uk_bc6_prev_result[16] = "absent";
static char uk_bc6_prev_degraded[160] = "none";
static int uk_bc6_boots;
/* boot-chain e2e phase7 (prev degraded 救援入口登记):
 * phase6 只登记上一 boot 裁决, 连续 degraded (boot loop
 * 形) 无计数、终端无单点救援入口。现 journal 扫描计尾部
 * 连续 degraded complete 数 prev_degraded_streak, 分隔行
 * 与 complete 行同带 rescue=none|available|recommended
 * (streak 0/1/>=2); prev degraded 时 complete 落 guest
 * 可读 /run/uk-init/rescue-hint (prev 阶段 + journal/账本
 * 路径), prev ok/absent 不建。只登记不阻断终端, 不做
 * 阶段回滚/救援 shell 本体, 只放行, 写/读/删保留。 */
static int uk_bc7_streak;
static const char *uk_bc7_rescue(void) {
    return uk_bc7_streak >= 2 ? "recommended"
         : uk_bc7_streak == 1 ? "available" : "none";
}
/* boot-chain e2e phase8 (streak 阈值 target 降级登记):
 * phase7 streak>=2 只升 rescue=recommended, 无 target
 * 降级登记面。现 streak>=2 登记 target_downgrade=
 * registered downgrade_target=rescue.target, 分隔行/
 * target 行/complete 行同源, rescue-hint 同带, 注册时
 * complete 落 /run/uk-init/target-downgrade (requested
 * 原 target + 理由)。只登记不真降级
 * (downgrade_applied=0): reached/服务/终端不变, 不
 * 阻断, 不做救援 shell 本体, 只放行, 写/读/删保留。 */
static const char *uk_bc8_downgrade(void) {
    return uk_bc7_streak >= 2 ? "registered" : "none";
}
/* boot-chain e2e phase11 (emergency 二级降级): phase10
 * rescue 仍 degraded 时下一 boot 仍 rescue。现 streak>=4
 * 且上一 boot 已真降级 (prev target=rescue/emergency 且
 * prev downgrade_applied=1, journal complete 同源解析)
 * 时计划 emergency.target level=2; streak2/3 仍 rescue
 * level=1。requested 已是 rescue/emergency 不重复降级
 * (applied=0 level=0), prev ok streak 清零自动回。 */
static char uk_bc11_prev_target[64] = "none";
static int uk_bc11_prev_applied;
static int uk_bc11_level;
static int uk_bc11_planned_level(void) {
    /* boot-chain e2e phase12 (显式 rescue 二级口径):
     * prev target=rescue/emergency 即该级已试, 不论显式
     * requested (applied=0) 或降级到达 (applied=1);
     * streak>=4 说明 prev 该级仍 degraded, 计划二级。
     * phase11 要求 prev_applied=1, 显式 rescue 持续
     * degraded 时永不二级。 */
    if (uk_bc7_streak >= 4 &&
        (!strcmp(uk_bc11_prev_target, "rescue.target") ||
         !strcmp(uk_bc11_prev_target, "emergency.target")))
        return 2;
    return uk_bc7_streak >= 2 ? 1 : 0;
}
static const char *uk_bc8_downgrade_target(void) {
    int lv = uk_bc11_planned_level();
    return lv == 2 ? "emergency.target"
         : lv == 1 ? "rescue.target" : "none";
}
/* boot-chain e2e phase10 (streak 阈值 target 真降级执行):
 * phase8 streak>=2 只登记 applied=0, boot loop 形仍每
 * boot 拉起同一服务集。现定版真执行: streak>=2 且
 * requested 非 rescue/emergency 时 boot target 真切
 * rescue.target, target 链/服务自启集按 rescue 收集,
 * target/complete/hint 文件同带 requested_target +
 * downgrade_applied=1; journal 分隔行写于 target 解析
 * 前, 仍为登记时快照 applied=0。终端照常, 只放行。 */
static char uk_bc10_requested[64];
static int uk_bc10_applied;
static void uk_bc6_token(const char *line, const char *name,
                         char *out, size_t cap) {
    char pat[40]; const char *p; size_t n = 0;
    snprintf(pat, sizeof(pat), " %s=", name);
    p = strstr(line, pat);
    if (!p) { snprintf(out, cap, "%s", "none"); return; }
    p += strlen(pat);
    while (p[n] && p[n] != ' ' && p[n] != '\n' &&
           n + 1 < cap &&
           ((p[n] >= 'a' && p[n] <= 'z') ||
            (p[n] >= '0' && p[n] <= '9') ||
            p[n] == '_' || p[n] == ',' || p[n] == '.' ||
            p[n] == '-'))
        n++;
    if (!n) { snprintf(out, cap, "%s", "none"); return; }
    memcpy(out, p, n); out[n] = 0;
}

/* boot-chain e2e phase1 (真 boot 链端到端): 此前 pivot/
 * mount/PID1/SELinux/服务/终端各段都有 stage 行但无统一
 * 账本, 顺序与完整性无单点证据, guest 内亦看不到 boot
 * 状态。现七阶段逐段登记: stderr 与 guest 可读
 * /run/uk-init/boot-chain 同源同一行, seq 按账本已有行数
 * 递增 (不另设计数器防分叉)。只登记不改各段语义, 服务
 * 失败计数进 complete 汇总不阻断终端 (同 systemd)。 */
static void uk_boot_chain_mark(uk_kernel *k, const char *stage,
                               const char *detail) {
    char line[896], mp[192];
    int seq = 1;
    int32_t fi;
    uk_memfs_path(k, "/run/uk-init/boot-chain", mp, sizeof(mp));
    fi = uk_file_find(k, mp);
    if (fi >= 0 && k->files[fi].data) {
        uint32_t i;
        for (i = 0; i < k->files[fi].len; i++)
            if (k->files[fi].data[i] == '\n') seq++;
    }
    snprintf(line, sizeof(line),
             "boot-chain: seq=%d stage=%s %s\n", seq, stage,
             detail ? detail : "");
    if (!strcmp(stage, "complete")) {
        /* phase6: complete 同带本次 boot_id/boots 与上一
         * boot 裁决 (seq=1 时扫 journal 定版)。 */
        size_t ln = strlen(line);
        if (ln && line[ln - 1] == '\n') line[--ln] = 0;
        if (!uk_bc6_boot_id[0]) {
            uk_sysctl_defaults(k);
            snprintf(uk_bc6_boot_id, sizeof(uk_bc6_boot_id),
                     "%s", k->sysctl_boot_id);
        }
        snprintf(line + ln, sizeof(line) - ln,
                 " boot_id=%s boots=%d prev_result=%s "
                 "prev_degraded_stages=%s "
                 "prev_degraded_streak=%d rescue=%s "
                 "target_downgrade=%s downgrade_target=%s "
                 "downgrade_applied=%d downgrade_level=%d "
                 "prev_target=%s prev_downgrade_applied=%d\n",
                 uk_bc6_boot_id, uk_bc6_boots,
                 uk_bc6_prev_result, uk_bc6_prev_degraded,
                 uk_bc7_streak, uk_bc7_rescue(),
                 uk_bc8_downgrade(),
                 uk_bc8_downgrade_target(),
                 uk_bc10_applied, uk_bc11_level,
                 uk_bc11_prev_target, uk_bc11_prev_applied);
    }
    /* 父目录须目录形态 + 盖 /run 挂载内容身份, 否则账本
     * 被 tmpfs 挂载 shadow 遮蔽 guest 读不到 (首版实测
     * seq 恒 1/cat ENOENT)。 */
    { int32_t di = uk_init_memfs_file(k, "/run/uk-init", 0);
      int mi;
      uk_init_memfs_write(k, "/run/uk-init/boot-chain", line);
      /* 未盖章前 uk_file_find 可见性过滤查不到, 直扫表 */
      { int q; fi = -1;
        for (q = 0; q < k->file_cap; q++)
            if (k->files[q].used &&
                !strcmp(k->files[q].path, mp)) { fi = q; break; } }
      for (mi = 0; mi < UK_NMOUNT; mi++)
          if (k->mounts[mi].used &&
              !strcmp(k->mounts[mi].guest, "/run")) {
              uint32_t cid =
                  uk_mount_content_id(&k->mounts[mi]);
              if (di >= 0) {
                  k->files[di].mnt_id = cid;
                  if ((k->files[di].mode & 0170000u) !=
                      0040000u && k->files[di].len == 0)
                      k->files[di].mode = 0040755u;
              }
              if (fi >= 0) k->files[fi].mnt_id = cid;
              break;
          } }
    /* boot-chain e2e phase5 (账本跨重启 persist): /run 账本
     * tmpfs 面重启即失, 上一 boot degraded 裁决无从追溯。
     * 同一行同源追加 /var/log/uk-init/boot-chain.log, 经
     * persist 上层落盘跨重启累积 (上层整树装入后追加不覆
     * 旧账); /run 账本仍只含本次 boot。journal 超
     * 256KiB 于本次 boot 首行 (seq=1) 前轮转保留尾部
     * 128KiB (换行对齐), 防无界增长。guest 可删 journal,
     * 下次 boot 重建; fstab tmpfs 盖 /var/log 时不 persist
     * 同真机口径登记。只放行, 写/读/删保留。 */
    { int32_t d1, d2;
      /* 上层懒装入 (首次 syscall 前): mark 在终端会话前,
       * 不先装入则 journal 新条目遮蔽上层旧账、flush 覆盖。 */
      uk_persist_ensure(k);
      d1 = uk_init_memfs_file(k, "/var/log", 0);
      d2 = uk_init_memfs_file(k, "/var/log/uk-init", 0);
      if (d1 >= 0 && k->files[d1].len == 0 &&
          (k->files[d1].mode & 0170000u) != 0040000u)
          k->files[d1].mode = 0040755u;
      if (d2 >= 0 && k->files[d2].len == 0 &&
          (k->files[d2].mode & 0170000u) != 0040000u)
          k->files[d2].mode = 0040755u;
      if (seq == 1) {
          char jp[192]; int32_t ji;
          uk_memfs_path(k, "/var/log/uk-init/boot-chain.log",
                        jp, sizeof(jp));
          ji = uk_file_find(k, jp);
          if (ji >= 0 && k->files[ji].data &&
              k->files[ji].len > 262144u) {
              uk_file *jf = &k->files[ji];
              uint32_t keep = 131072u, off = jf->len - keep;
              while (off < jf->len && jf->data[off] != '\n')
                  off++;
              if (off < jf->len) off++;
              memmove(jf->data, jf->data + off, jf->len - off);
              jf->len -= off;
          }
          /* phase6: 扫既有 journal 定 prev 裁决/boots 计数,
           * 写 boot-id 分隔行 (仅 journal)。 */
          { int nbid = 0, ncomp = 0;
            char sep[896];
            uk_bc7_streak = 0;
            snprintf(uk_bc11_prev_target,
                     sizeof(uk_bc11_prev_target), "none");
            uk_bc11_prev_applied = 0;
            snprintf(uk_bc6_prev_result,
                     sizeof(uk_bc6_prev_result), "absent");
            snprintf(uk_bc6_prev_degraded,
                     sizeof(uk_bc6_prev_degraded), "none");
            if (ji >= 0 && k->files[ji].data) {
                const char *d = (const char *)k->files[ji].data;
                uint32_t len = k->files[ji].len, pos = 0;
                while (pos < len) {
                    uint32_t e = pos;
                    char lb[512]; uint32_t n;
                    while (e < len && d[e] != '\n') e++;
                    n = e - pos;
                    if (n >= sizeof(lb)) n = sizeof(lb) - 1;
                    memcpy(lb, d + pos, n); lb[n] = 0;
                    if (!strncmp(lb,
                            "boot-chain: stage=boot-id ", 26))
                        nbid++;
                    else if (!strncmp(lb, "boot-chain: seq=",
                                      16) &&
                             strstr(lb, " stage=complete ")) {
                        char res[16];
                        ncomp++;
                        uk_bc6_token(lb, "result", res,
                                     sizeof(res));
                        if (!strcmp(res, "ok") ||
                            !strcmp(res, "degraded")) {
                            /* phase7: 尾部连续 degraded
                             * 计数, ok 清零。 */
                            uk_bc7_streak =
                                !strcmp(res, "degraded")
                                    ? uk_bc7_streak + 1 : 0;
                            snprintf(uk_bc6_prev_result,
                                     sizeof(uk_bc6_prev_result),
                                     "%s", res);
                            uk_bc6_token(lb, "degraded_stages",
                                         uk_bc6_prev_degraded,
                                         sizeof(
                                             uk_bc6_prev_degraded));
                            /* phase11: 上一 boot 实际 target
                             * 与是否真降级, 二级判定同源。 */
                            { char pa[8];
                              uk_bc6_token(lb, "target",
                                           uk_bc11_prev_target,
                                           sizeof(
                                               uk_bc11_prev_target));
                              uk_bc6_token(lb,
                                           "downgrade_applied",
                                           pa, sizeof(pa));
                              uk_bc11_prev_applied =
                                  !strcmp(pa, "1"); }
                        }
                    }
                    pos = e + 1;
                }
            }
            uk_bc6_boots = (nbid > ncomp ? nbid : ncomp) + 1;
            uk_sysctl_defaults(k);
            snprintf(uk_bc6_boot_id, sizeof(uk_bc6_boot_id),
                     "%s", k->sysctl_boot_id);
            snprintf(sep, sizeof(sep),
                     "boot-chain: stage=boot-id boot_id=%s "
                     "boots=%d prev_result=%s "
                     "prev_degraded_stages=%s "
                     "prev_degraded_streak=%d rescue=%s "
                     "target_downgrade=%s "
                     "downgrade_target=%s "
                     "downgrade_applied=0 planned_level=%d "
                     "prev_target=%s "
                     "prev_downgrade_applied=%d\n",
                     uk_bc6_boot_id, uk_bc6_boots,
                     uk_bc6_prev_result, uk_bc6_prev_degraded,
                     uk_bc7_streak, uk_bc7_rescue(),
                     uk_bc8_downgrade(),
                     uk_bc8_downgrade_target(),
                     uk_bc11_planned_level(),
                     uk_bc11_prev_target,
                     uk_bc11_prev_applied);
            uk_init_memfs_write(k,
                                "/var/log/uk-init/boot-chain.log",
                                sep);
          }
      }
      uk_init_memfs_write(k, "/var/log/uk-init/boot-chain.log",
                          line); }
    /* phase7: prev degraded 时落救援入口文件 (complete 时
     * prev/streak 已定版, 终端开前 guest 可读; /run tmpfs
     * 面每 boot 重建, prev ok/absent 不建, guest 可删)。
     * phase8: hint 同带降级三字段; streak>=2 另落
     * target-downgrade 登记文件 (requested_target 取
     * complete detail 的 target= 同源, applied=0)。 */
    if (!strcmp(stage, "complete") && uk_bc7_streak > 0) {
        char hint[1024], hp[192];
        int32_t hi; int mi, q;
        snprintf(hint, sizeof(hint),
                 "prev_result=%s\n"
                 "prev_degraded_stages=%s\n"
                 "prev_degraded_streak=%d\n"
                 "rescue=%s\n"
                 "target_downgrade=%s\n"
                 "downgrade_target=%s\n"
                 "downgrade_applied=%d\n"
                 "downgrade_level=%d\n"
                 "prev_target=%s\n"
                 "prev_downgrade_applied=%d\n"
                 "journal=/var/log/uk-init/boot-chain.log\n"
                 "boot_chain=/run/uk-init/boot-chain\n"
                 "hint=previous boot degraded; inspect "
                 "journal and degraded stages, fix cause, "
                 "reboot\n",
                 uk_bc6_prev_result, uk_bc6_prev_degraded,
                 uk_bc7_streak, uk_bc7_rescue(),
                 uk_bc8_downgrade(),
                 uk_bc8_downgrade_target(),
                 uk_bc10_applied, uk_bc11_level,
                 uk_bc11_prev_target, uk_bc11_prev_applied);
        uk_init_memfs_write(k, "/run/uk-init/rescue-hint", hint);
        if (uk_bc7_streak >= 2) {
            char down[896], req[64];
            /* phase10: complete detail target= 已是降级后
             * reached, requested 取解析时定版全局。 */
            if (uk_bc10_requested[0])
                snprintf(req, sizeof(req), "%s",
                         uk_bc10_requested);
            else
                uk_bc6_token(detail ? detail : "", "target",
                             req, sizeof(req));
            snprintf(down, sizeof(down),
                     "prev_result=%s\n"
                     "prev_degraded_stages=%s\n"
                     "prev_degraded_streak=%d\n"
                     "rescue=%s\n"
                     "target_downgrade=registered\n"
                     "requested_target=%s\n"
                     "downgrade_target=%s\n"
                     "downgrade_applied=%d\n"
                     "downgrade_level=%d\n"
                     "prev_target=%s\n"
                     "prev_downgrade_applied=%d\n"
                     "reason=%s\n"
                     "journal=/var/log/uk-init/"
                     "boot-chain.log\n"
                     "boot_chain=/run/uk-init/boot-chain\n"
                     "hint=downgrade applied; downgrade "
                     "target reached, fix cause, reboot\n",
                     uk_bc6_prev_result,
                     uk_bc6_prev_degraded, uk_bc7_streak,
                     uk_bc7_rescue(), req,
                     uk_bc8_downgrade_target(),
                     uk_bc10_applied, uk_bc11_level,
                     uk_bc11_prev_target,
                     uk_bc11_prev_applied,
                     uk_bc11_level == 2
                         ? "prev-rescue-degraded-streak-threshold"
                         : "prev-degraded-streak-threshold");
            uk_init_memfs_write(k,
                                "/run/uk-init/target-downgrade",
                                down);
        }
        /* 两文件同盖 /run 挂载身份, 否则 tmpfs shadow
         * 遮蔽 guest 读不到 (同账本口径)。 */
        for (mi = 0; mi < UK_NMOUNT; mi++)
            if (k->mounts[mi].used &&
                !strcmp(k->mounts[mi].guest, "/run")) {
                uint32_t cid =
                    uk_mount_content_id(&k->mounts[mi]);
                const char *names[2] = {
                    "/run/uk-init/rescue-hint",
                    "/run/uk-init/target-downgrade" };
                int ni;
                for (ni = 0; ni < 2; ni++) {
                    uk_memfs_path(k, names[ni], hp,
                                  sizeof(hp));
                    hi = -1;
                    for (q = 0; q < k->file_cap; q++)
                        if (k->files[q].used &&
                            !strcmp(k->files[q].path, hp)) {
                            hi = q; break;
                        }
                    if (hi >= 0) k->files[hi].mnt_id = cid;
                }
                break;
            }
    }
    fputs(line, stderr);
}

/* boot-chain e2e phase2 (阶段失败面账本): phase1 只登记顺序
 * 与计数, 策略被拒/服务失败时 complete 无裁决、guest 账本无
 * complete 行, 失败靠读计数推断。现失败阶段 result=degraded
 * 并入名单 (去重), complete 裁决 result=ok|degraded +
 * degraded_stages 同源入账本; degraded 不阻断终端同 systemd,
 * 只放行不变。 */
static void uk_boot_chain_degrade(uk_boot_info *bi,
                                  const char *stage) {
    size_t cur = strlen(bi->boot_degraded);
    size_t sl = strlen(stage);
    const char *p = bi->boot_degraded;
    while (*p) { /* 已在名单不重复 */
        const char *e = strchr(p, ',');
        size_t n = e ? (size_t)(e - p) : strlen(p);
        if (n == sl && !strncmp(p, stage, sl)) return;
        if (!e) break;
        p = e + 1;
    }
    if (cur + sl + 2 > sizeof(bi->boot_degraded)) return;
    snprintf(bi->boot_degraded + cur,
             sizeof(bi->boot_degraded) - cur, "%s%s",
             cur ? "," : "", stage);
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
/* init-boot phase18: unit 文件名 kind 解析 (service/timer/
 * socket), base 去后缀; 非三 kind 回 -1。boot 发现/wants
 * 自启同名三 kind 各占一位, 不再只认 .service。 */
static int uk_init_boot_unit_kind(const char *fn, char *base,
                                  size_t cap) {
    size_t ln = strlen(fn), sl;
    int kind;
    if (ln > 8 && !strcmp(fn + ln - 8, ".service")) {
        kind = 0; sl = 8;
    } else if (ln > 7 && !strcmp(fn + ln - 7, ".socket")) {
        kind = 2; sl = 7;
    } else if (ln > 6 && !strcmp(fn + ln - 6, ".timer")) {
        kind = 1; sl = 6;
    } else return -1;
    if (ln - sl >= cap) return -1;
    memcpy(base, fn, ln - sl); base[ln - sl] = 0;
    return kind;
}
static int uk_init_boot_kind_seen(char names[][64], int kinds[],
                                  int n, const char *name,
                                  int kind) {
    int i;
    for (i = 0; i < n; i++)
        if (kinds[i] == kind && !strcmp(names[i], name)) return 1;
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
        "basic.target", "sysinit.target", "sockets.target",
        "timers.target", NULL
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
    int names_kind[UK_NSVC], autostart_kind[UK_NSVC];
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
    uk_boot_chain_mark(k, "pid1",
                       "comm=ukinit pid=1 uid=0 result=ok");
    /* hostname: /etc/hostname 首行, 缺失保留 ukernel 默认。
     * boot-chain e2e phase4: 坏内容 (空/非法字符/标签形坏)
     * 旧面照设或静默保留, complete 看不到; 现校验后才设名,
     * 无效保留默认登记 degraded, 缺失 source=default 不算
     * 失败 (同 systemd 默认名口径)。 */
    { const char *hsrc = "default";
      int hbad = 0;
      if (!uk_boot_guest_resolve(bi->rootfs, "/etc/hostname",
                                 host, sizeof(host))) {
          FILE *f = fopen(host, "r");
          text[0] = 0;
          if (f && fgets(text, sizeof(text), f)) {
              char *e = text + strlen(text);
              while (e > text && (e[-1] == '\n' || e[-1] == '\r' ||
                                  e[-1] == ' ' || e[-1] == '\t'))
                  *--e = 0;
          }
          if (f) fclose(f);
          if (!f || !text[0]) hbad = 1;
          else {
              size_t li, ll = 0, tl = strlen(text);
              if (tl > 253 || text[0] == '.' || text[0] == '-' ||
                  text[tl - 1] == '.' || text[tl - 1] == '-')
                  hbad = 1;
              for (li = 0; !hbad && li < tl; li++) {
                  char c = text[li];
                  if (c == '.') {
                      if (!ll || text[li - 1] == '-') hbad = 1;
                      ll = 0;
                  } else if ((c >= 'a' && c <= 'z') ||
                             (c >= 'A' && c <= 'Z') ||
                             (c >= '0' && c <= '9') ||
                             (c == '-' && ll)) {
                      if (++ll > 63) hbad = 1;
                  } else hbad = 1;
              }
          }
          if (hbad) hsrc = "invalid";
          else {
              uk_extra_set_hostname(k, text, 0);
              hsrc = "file";
          }
      }
      fprintf(stderr, "init-boot: stage=hostname name=%s\n",
              uk_extra_hostname(k));
      { char det[192];
        if (hbad) uk_boot_chain_degrade(bi, "hostname");
        snprintf(det, sizeof(det),
                 "name=%s source=%s result=%s",
                 uk_extra_hostname(k), hsrc,
                 hbad ? "degraded" : "ok");
        uk_boot_chain_mark(k, "hostname", det); } }
    /* dev/run: 合成 dev 节点由 guest 内核生成 (console/null/
     * zero/full/tty/ptmx/pts/stdin/out/err), init 补挂载点与
     * 运行目录; random/urandom 合成面 phase2 已建
     * (uk_f_slice dev=3/4, 熵源同 getrandom)。 */
    /* boot-chain e2e phase4: dev 子面入账本, pts/shm 挂载
     * rc 旧面忽略 (表满静默无挂载), 现失败登记 degraded。 */
    { int pts_rc = uk_boot_add_mount(k, "/dev/pts", "devpts", 0);
      int shm_rc = uk_boot_add_mount(k, "/dev/shm", "tmpfs", 0);
      char det[256];
      uk_init_memfs_file(k, "/run/systemd", 0);
      uk_init_memfs_file(k, "/run/uk-init", 0);
      uk_init_memfs_file(k, "/run/uk-init/enabled", 0);
      fprintf(stderr,
              "init-boot: stage=dev nodes=console,null,zero,full,"
              "tty,ptmx,pts,stdin,stdout,stderr,random,urandom "
              "random=present "
              "run=tmpfs shm=tmpfs\n");
      if (pts_rc || shm_rc) uk_boot_chain_degrade(bi, "dev");
      snprintf(det, sizeof(det),
               "nodes=console,null,zero,full,tty,ptmx,pts,"
               "stdin,stdout,stderr,random,urandom "
               "pts=%s shm=%s result=%s",
               pts_rc ? "failed" : "ok",
               shm_rc ? "failed" : "ok",
               (pts_rc || shm_rc) ? "degraded" : "ok");
      uk_boot_chain_mark(k, "dev", det); }
    /* phase5: /etc/fstab 挂载阶段 (此前不解析, rootfs 声明
     * 的挂载点形同虚设)。合法条目入 guest 挂载表 (ro 选项
     * 入表, /proc/mounts 同源); 已有挂载点与根条目去重不
     * 重复入表 (mount 表去重销账); noauto/swap 跳过登记;
     * 坏行 (字段不足/相对路径/.. 段) 响亮计数不假装挂载。
     * 宿主目录不 bind, 同既有 tmpfs 模型口径。 */
    { int added = 0, dedup = 0, skipped = 0, invalid = 0;
      int automount = 0, mount_full = 0;
      /* boot-chain e2e phase9 (fstab 挂载表满分类): 合法
       * 条目超挂载表容量 (UK_NMOUNT, boot/dev 先占后余槽)
       * 入表失败旧面一律计 invalid 与坏行混账, 账本看不出
       * 容量问题。现表满单独计 mount_full (收集表 64 上限
       * 溢出同容量面), 逐条 fstab-reject
       * reason=mount-table-full, 账本同带 mount_full 与
       * reason, invalid 只计真坏行; 任一 >0 degraded 不
       * 阻断终端, 已挂条目照常, 只放行写/读/删保留。 */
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
              if (nent >= 64) { /* phase9 收集表容量溢出 */
                  mount_full++;
                  fprintf(stderr,
                          "init-boot: stage=fstab-reject "
                          "point=%s reason=mount-table-full\n",
                          mp);
                  continue;
              }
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
                mrc = uk_boot_add_mount_ex(k, ent[a].mp,
                                           ent[a].fst,
                                           ent[a].ro, 1);
            }
            if (mrc) { /* phase9: 入表失败唯一因表满 */
                mount_full++;
                fprintf(stderr,
                        "init-boot: stage=fstab-reject "
                        "point=%s reason=mount-table-full\n",
                        ent[a].mp);
                continue;
            }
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
              "skipped=%d invalid=%d automount=%d "
              "mount_full=%d\n",
              added, dedup, skipped, invalid, automount,
              mount_full);
      /* boot-chain e2e phase3 (fstab 子面入账本): phase2
       * fstab 坏行只在 init-boot stderr 计数, complete 裁决
       * 看不到。现 fstab 为账本阶段 (pid1 后 selinux-load
       * 前, seq 顺延 complete=9), invalid>0 登记 degraded
       * 入名单; 合法条目照挂不连带, degraded 不阻断终端。 */
      { char det[256];
        if (invalid > 0 || mount_full > 0)
            uk_boot_chain_degrade(bi, "fstab");
        snprintf(det, sizeof(det),
                 "mounts=%d dedup=%d skipped=%d invalid=%d "
                 "automount=%d mount_full=%d result=%s%s",
                 added, dedup, skipped, invalid, automount,
                 mount_full,
                 (invalid > 0 || mount_full > 0)
                     ? "degraded" : "ok",
                 mount_full > 0
                     ? " reason=mount-table-full" : "");
        uk_boot_chain_mark(k, "fstab", det); } }
    /* SELinux 策略加载: rootfs 内策略优先 (init 真加载面),
     * 校验失败响亮登记并保留宿主预载, 不静默冒充已加载。 */
    { static const char *pol_cands[] = {
          "/etc/selinux/guest_distro.ukp",
          "/etc/selinux/policy.ukp", NULL };
      const char *src = k->guest_pol ? "host-preload" : "absent";
      int pol_rejected = 0; /* boot-chain phase2 */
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
              pol_rejected = 1;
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
              k->guest_pol ? k->guest_pol->ntype : 0);
      { char det[192];
        int degraded = pol_rejected || !strcmp(src, "absent");
        if (degraded) uk_boot_chain_degrade(bi, "selinux-load");
        snprintf(det, sizeof(det),
                 "source=%s rules=%u allow_only=1 result=%s%s",
                 src, k->guest_pol ? k->guest_pol->nrule : 0,
                 degraded ? "degraded" : "ok",
                 pol_rejected ? " rejected=1" : "");
        uk_boot_chain_mark(k, "selinux-load", det); } }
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
    /* boot-chain e2e phase10: 真降级执行点 (链构建前,
     * 服务集随 rescue.target.wants; requested 已是
     * rescue/emergency 不重复降级 applied=0)。 */
    snprintf(uk_bc10_requested, sizeof(uk_bc10_requested),
             "%s", boot_target);
    uk_bc10_applied = 0;
    uk_bc11_level = 0;
    /* phase11: planned level 定实际降级 target (1=rescue,
     * 2=emergency), 服务集随其 .wants 收集。
     * phase12: requested 已在计划级不重复降级 (streak2/3
     * 显式 rescue 维持), 但计划二级时显式 rescue 真切
     * emergency; requested=emergency 已是最低级不降级。 */
    if (uk_bc11_planned_level() > 0 &&
        strcmp(boot_target, uk_bc8_downgrade_target()) &&
        strcmp(boot_target, "emergency.target")) {
        uk_bc11_level = uk_bc11_planned_level();
        snprintf(boot_target, sizeof(boot_target), "%s",
                 uk_bc8_downgrade_target());
        uk_bc10_applied = 1;
        fprintf(stderr,
                "init-boot: stage=target-downgrade "
                "requested_target=%s reached=%s "
                "downgrade_applied=1 downgrade_level=%d "
                "prev_target=%s "
                "prev_downgrade_applied=%d reason=%s\n",
                uk_bc10_requested, boot_target,
                uk_bc11_level, uk_bc11_prev_target,
                uk_bc11_prev_applied,
                uk_bc11_level == 2
                    ? "prev-rescue-degraded-streak-threshold"
                    : "prev-degraded-streak-threshold");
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
    /* boot-chain e2e phase3 (target 子面): 链内 target 既非
     * 已知内置又无 unit 文件者计 chain_missing (Wants 指向
     * 不存在的 target 旧面静默入链), 与 default.target
     * 坏链回退 (source=invalid) 同入 target degraded 裁决,
     * 见下方 target 账本行。 */
    { int cm = 0; char thost[1100];
      for (i = 0; i < nchain; i++)
          if (!uk_init_boot_target_known(chain[i]) &&
              uk_init_boot_target_file(bi, chain[i], thost,
                                       sizeof(thost)))
              cm++;
      bi->boot_chain_missing = cm; }
    fprintf(stderr,
            "init-boot: stage=default-target target=%s "
            "requested_target=%s downgrade_applied=%d "
            "downgrade_level=%d source=%s chain=",
            boot_target, uk_bc10_requested,
            uk_bc10_applied, uk_bc11_level, target_src);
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
            char base[64];
            int kind = uk_init_boot_unit_kind(de->d_name, base,
                                              sizeof(base));
            if (kind < 0) continue;
            if (nnames < UK_NSVC &&
                !uk_init_boot_kind_seen(names, names_kind,
                                        nnames, base, kind)) {
                snprintf(names[nnames], 64, "%s", base);
                names_kind[nnames++] = kind;
            }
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
            char base[64];
            int kind = uk_init_boot_unit_kind(de->d_name, base,
                                              sizeof(base));
            if (kind < 0) continue;
            if (nauto < UK_NSVC &&
                !uk_init_boot_kind_seen(autostart, autostart_kind,
                                        nauto, base, kind)) {
                snprintf(autostart[nauto], 64, "%s", base);
                autostart_kind[nauto++] = kind;
            }
            if (nnames < UK_NSVC &&
                !uk_init_boot_kind_seen(names, names_kind,
                                        nnames, base, kind)) {
                snprintf(names[nnames], 64, "%s", base);
                names_kind[nnames++] = kind;
            }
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
          uk_svc *s = uk_svc_find_kind(k, names[i], 1,
                                       names_kind[i]);
          int want = uk_init_boot_kind_seen(autostart,
                                            autostart_kind,
                                            nauto, names[i],
                                            names_kind[i]);
          if (!s || !uk_svc_known(s)) { skipped++; continue; }
          if (want) s->enabled = 1;
          if (!want && !s->enabled) {
              skipped++;
              fprintf(stderr,
                      "init-boot: service=%s%s autostart=0 "
                      "reason=%s\n", s->name,
                      uk_svc_kind_suffix(uk_svc_kind(s)),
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
          fprintf(stderr, "%s%s%s", i ? "," : "",
                  cand[ord[i]]->name,
                  uk_svc_kind_suffix(
                      uk_svc_kind(cand[ord[i]])));
      fprintf(stderr, "\n");
      for (i = 0; i < nord; i++) {
        uk_svc *s = cand[ord[i]];
        if (uk_svc_start(k, s) != 0) {
            failed++;
            fprintf(stderr,
                    "init-boot: service=%s%s started=0 "
                    "state=failed\n", s->name,
                    uk_svc_kind_suffix(uk_svc_kind(s)));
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
        if (s->state == 2) failed++;
        else { started++; uk_init_boot_record(s); }
        fprintf(stderr,
                "init-boot: service=%s%s started=%d state=%s "
                "type=%s\n", s->name,
                uk_svc_kind_suffix(uk_svc_kind(s)),
                s->state != 2,
                s->state == 1 ? "active" :
                s->state == 2 ? "failed" : "inactive", s->type);
      }
    }
    fprintf(stderr,
            "init-boot: stage=services units=%d autostart=%d "
            "started=%d failed=%d skipped=%d\n",
            nnames, nauto, started, failed, skipped);
    { char det[192];
      if (failed > 0) uk_boot_chain_degrade(bi, "services");
      snprintf(det, sizeof(det),
               "units=%d autostart=%d started=%d failed=%d "
               "skipped=%d result=%s", nnames, nauto, started,
               failed, skipped,
               failed > 0 ? "degraded" : "ok");
      uk_boot_chain_mark(k, "services", det); }
    fprintf(stderr,
            "init-boot: stage=target reached=%s "
            "failed_units=%d\n", boot_target, failed);
    snprintf(bi->boot_target, sizeof(bi->boot_target), "%s",
             boot_target);
    bi->boot_failed = failed;
    { char det[512];
      /* boot-chain e2e phase3: target 行带 source/
       * chain_missing/result; 坏链回退或链内缺失登记
       * degraded, 到达回退 target 本身不冒充到达坏 target。 */
      int degraded = !strcmp(target_src, "invalid") ||
                     bi->boot_chain_missing > 0;
      if (degraded) uk_boot_chain_degrade(bi, "target");
      /* phase10: target 行同带 requested/applied 真值,
       * reached 为降级后实际到达。 */
      snprintf(det, sizeof(det),
               "reached=%s requested_target=%s "
               "failed_units=%d source=%s "
               "chain_missing=%d result=%s "
               "target_downgrade=%s downgrade_target=%s "
               "downgrade_applied=%d downgrade_level=%d "
               "prev_target=%s prev_downgrade_applied=%d",
               boot_target, uk_bc10_requested, failed,
               target_src,
               bi->boot_chain_missing,
               degraded ? "degraded" : "ok",
               uk_bc8_downgrade(),
               uk_bc8_downgrade_target(),
               uk_bc10_applied, uk_bc11_level,
               uk_bc11_prev_target, uk_bc11_prev_applied);
      uk_boot_chain_mark(k, "target", det); }
    fprintf(stderr,
            "init-boot: stage=getty tty=tty1 login=root "
            "shell=%s\n", bi->init);
}

/* ROOTFS-BOOT-XBIT-FIX2: status/doctor 与 boot 同源单点。
 * 外部报告 status 路径与 boot 路径分叉 (status 指私有 Ubuntu,
 * boot 走公有 rootfs)。本面与 boot 共用同一 discover 与同一
 * 格式化函数, 字段逐字同源, 不另算来源/init/xbit。 */
/* XBIT-FIX3: 字段值百分号转义 (空格/%/=/控制符 -> %XX),
 * 路径含空格不破 Seltran doctor 的 key=value 解析; 普通
 * 路径/值逐字不变。reason= 恒为行尾自由文本, 不转义。 */
static void uk_boot_field_escape(const char *in, char *out,
                                 size_t cap) {
    size_t o = 0;
    const unsigned char *p = (const unsigned char *)in;
    if (!cap) return;
    while (*p && o + 4 < cap) {
        if (*p <= 0x20 || *p == 0x7f || *p == '%' || *p == '=')
            o += (size_t)snprintf(out + o, cap - o, "%%%02X", *p);
        else
            out[o++] = (char)*p;
        p++;
    }
    out[o] = 0;
}
/* XBIT-FIX3: 失败结构化分类, doctor 按 code 展示不解析
 * 英文自由文本。XBIT-FIX4 起 discover 逐点登记
 * bi->reason_code 为主, 本文本分类仅作未登记面兜底
 * (子串判定会被路径/目录名误导, 不再作主判)。 */
static const char *uk_boot_reason_code(const char *err) {
    if (!err) return "validate-failed";
    if (strstr(err, "interp ") && strstr(err, "unreadable"))
        return "interp-unreadable";
    if (strstr(err, "interp ")) return "interp-missing";
    if (strstr(err, "no-xbit")) return "init-no-xbit";
    if (strstr(err, "not-elf-or-script") ||
        strstr(err, "malformed ELF") ||
        strstr(err, "not ELF or #!"))
        return "init-not-elf";
    if (strstr(err, "no rootfs found")) return "no-rootfs";
    if (strstr(err, "is not a directory")) return "not-directory";
    if (strstr(err, "is app-private directory"))
        return "app-private";
    if (strstr(err, "persist")) return "persist-parent";
    if (strstr(err, "not fully readable") ||
        strstr(err, "not readable (opendir)") ||
        strstr(err, "tree too deep"))
        return "rwd";
    if (strstr(err, "missing")) return "init-missing";
    if (strstr(err, "too long")) return "path-too-long";
    return "validate-failed";
}
/* XBIT-FIX4: reason 自由文本含路径时, 路径内换行/控制符
 * 会劈开 status 单行解析; 原地转 %XX (空格/%/= 保留,
 * 普通文本逐字不变), 调用方再打印 err 同样单行。 */
static void uk_boot_sanitize_err(char *err, size_t errcap) {
    char tmp[2048]; size_t o = 0; const unsigned char *p;
    if (!err || !errcap) return;
    for (p = (const unsigned char *)err; *p && o + 4 < sizeof(tmp);
         p++) {
        if (*p < 0x20 || *p == 0x7f)
            o += (size_t)snprintf(tmp + o, sizeof(tmp) - o,
                                  "%%%02X", *p);
        else
            tmp[o++] = (char)*p;
    }
    tmp[o] = 0;
    snprintf(err, errcap, "%s", tmp);
}
static const char *uk_boot_origin(const uk_boot_info *bi) {
    if (!bi->rootfs[0]) return "absent";
    return uk_host_public(bi->rootfs) ? "public" : "nonpublic";
}
static void uk_boot_info_format(const uk_boot_info *bi,
                                char *out, size_t cap) {
    char os[192], init[6144], interp[6144], rootfs[12288]; /* XBIT-FIX37 */
    uk_boot_field_escape(bi->os_id[0] ? bi->os_id : "absent",
                         os, sizeof(os));
    uk_boot_field_escape(bi->init[0] ? bi->init : "-",
                         init, sizeof(init));
    uk_boot_field_escape(bi->interp[0] ? bi->interp : "-",
                         interp, sizeof(interp));
    uk_boot_field_escape(bi->rootfs[0] ? bi->rootfs : "-",
                         rootfs, sizeof(rootfs));
    /* 字段序与旧 stage=validate 行兼容 (os 首), source/rootfs
     * 插入 private 后, status/boot 共用同一串。 */
    snprintf(out, cap,
             "os=%s init=%s interp=%s rwd=full dirs=%d "
             "persist_parent=%s private=0 source=%s rootfs=%s "
             "rootfs_origin=%s init_mode=%04o init_xbit=%s",
             os, init, interp,
             bi->dirs,
             bi->persist_parent[0] ? bi->persist_parent : "-",
             bi->source[0] ? bi->source : "-",
             rootfs,
             uk_boot_origin(bi),
             bi->init_mode,
             bi->init_xbit ? "present" : "absent-public-fuse");
}

/* doctor/status 面: 只 discover+validate 不 exec, 来源优先级
 * 与 boot 逐字相同 (显式 > UK_ROOTFS_BOOT_DIR > 公有候选),
 * 失败响亮 status=fail, 不静默切私有。返回 0/-1。 */
static int uk_rootfs_status_run(const char *explicit_dir,
                                const char *init_override,
                                char *err, size_t errcap) {
    uk_boot_info bi;
    char info[4096], rootfs[3072];
    if (uk_rootfs_boot_discover(explicit_dir, init_override, &bi,
                                err, errcap)) {
        uk_boot_field_escape(bi.rootfs[0] ? bi.rootfs : "-",
                             rootfs, sizeof(rootfs));
        uk_boot_sanitize_err(err, errcap);
        printf("rootfs-status: status=fail source=%s rootfs=%s "
               "rootfs_origin=%s boot_same_source=1 "
               "reason_code=%s reason=%s\n",
               bi.source[0] ? bi.source : "-",
               rootfs,
               uk_boot_origin(&bi),
               bi.reason_code[0] ? bi.reason_code
                                 : uk_boot_reason_code(err), err);
        return -1;
    }
    uk_boot_info_format(&bi, info, sizeof(info));
    printf("rootfs-status: status=ok %s boot_same_source=1\n",
           info);
    return 0;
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
                                err, errcap)) {
        /* 与 status 同一逐点 reason_code + 同源字段,
         * doctor/boot 同因同路径。 */
        char rootfs[3072];
        uk_boot_field_escape(bi.rootfs[0] ? bi.rootfs : "-",
                             rootfs, sizeof(rootfs));
        uk_boot_sanitize_err(err, errcap);
        fprintf(stderr,
                "rootfs-boot: stage=validate status=fail "
                "source=%s rootfs=%s rootfs_origin=%s "
                "reason_code=%s\n",
                bi.source[0] ? bi.source : "-",
                rootfs, uk_boot_origin(&bi),
                bi.reason_code[0] ? bi.reason_code
                                  : uk_boot_reason_code(err));
        return -1;
    }
    { char info[4096], rootfs[3072];
      uk_boot_info_format(&bi, info, sizeof(info));
      uk_boot_field_escape(bi.rootfs, rootfs, sizeof(rootfs));
      fprintf(stderr,
              "rootfs-boot: stage=discover source=%s rootfs=%s\n"
              "rootfs-boot: stage=validate %s\n",
              bi.source, rootfs, info); }
    if (check_only) {
        /* EXTERNAL-REPORT-BUGS p1: check 面明示未执行 init,
         * 不冒充实际启动验收 (外部报告 boot-check 过但
         * init 未验收)。 */
        fprintf(stderr, "rootfs-boot: stage=check ok (no exec) "
                        "executed=0 init_exec=not-run "
                        "acceptance=check-only\n");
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
    /* 3. chdir(new_root) -> pivot_root(".",".") -> chdir("/")。
     * boot-chain e2e phase1: 旧面先 mount 后 pivot, 与真
     * boot 链序 (pivot 后在新根内挂 proc/sys/dev/run) 相反,
     * 账本顺序亦无从钉版; 现换序, 挂载点 guest 路径不变。 */
    snprintf(k->procs[0].root_prefix,
             sizeof(k->procs[0].root_prefix), "/");
    snprintf(k->cwd, sizeof(k->cwd), "/"); k->cwd_fi = -1;
    k->cwd_deleted = 0;
    snprintf(k->procs[0].cwd, sizeof(k->procs[0].cwd), "/");
    k->procs[0].cwd_fi = -1; k->procs[0].cwd_deleted = 0;
    fprintf(stderr,
            "rootfs-boot: stage=pivot chdir=new_root "
            "pivot_root(\".\",\".\") chdir=/ new_root=/ "
            "model=root_prefix proot=0\n");
    /* 4. 新根内 bind/mount proc/sys/dev/run: /sys 只读、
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
        /* boot-chain phase2: mount 失败也落账 (stderr 面;
         * /run 未挂时 guest 账本文件可能被 shadow, 不冒充
         * guest 可读)。 */
        uk_boot_chain_mark(k, "pivot",
                           "new_root=/ proot=0 result=ok");
        uk_boot_chain_mark(k, "mount",
                           "result=failed "
                           "reason=mount-table-full");
        uk_persist_unbind_rootfs(k, bound);
        return -1;
    }
    fprintf(stderr,
            "rootfs-boot: stage=mount root=bind proc=bind "
            "sys=ro dev=bind run=tmpfs cgroup=delegated\n");
    /* boot-chain 账本在 /run 挂载后落账 (pivot 行同序补记,
     * 账本文件本身在新根 /run tmpfs 面内)。 */
    uk_boot_chain_mark(k, "pivot",
                       "new_root=/ proot=0 result=ok");
    uk_boot_chain_mark(k, "mount",
                       "proc=bind sys=ro dev=bind run=tmpfs "
                       "cgroup=delegated result=ok");
    /* 5. umount2(".",MNT_DETACH) 卸旧根, 不可见。 */
    fprintf(stderr,
            "rootfs-boot: stage=umount umount2(\".\",MNT_DETACH) "
            "old_root_visible=0\n");
    fprintf(stderr,
            "rootfs_boot=OK ns=%u userns=%u pidns=%u pid1=1 pivoted=1 "
            "kernel_model=guest-userspace selinux_scope=guest-ukp\n",
            (unsigned)k->cur_pid, 1u, 1u);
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
    { char det[192];
      snprintf(det, sizeof(det),
               "tty=tty1 shell=%s uid=0 result=ok", bi.init);
      uk_boot_chain_mark(k, "terminal", det); }
    /* boot-chain phase2: complete 裁决单源入账本 (phase4
     * hostname/dev 入账本后 seq=11 stages=10, guest cat
     * 同见), 不再 stderr 独有无裁决汇总行。 */
    { char det[320];
      snprintf(det, sizeof(det),
               "stages=10 target=%s failed_units=%d result=%s "
               "degraded_stages=%s selinux=allow-only",
               bi.boot_target[0] ? bi.boot_target
                                 : "multi-user.target",
               bi.boot_failed,
               bi.boot_degraded[0] ? "degraded" : "ok",
               bi.boot_degraded[0] ? bi.boot_degraded : "none");
      uk_boot_chain_mark(k, "complete", det); }
    trc = uk_terminal_session(k, bi.rootfs, bi.init, input, input_len,
                              chan, 0, 0, &tres);
    fprintf(stderr,
            "rootfs-boot: stage=session exit=%d uid=%d gid=%d "
            "scontext=%s chan_used=%d steps=%llu\n",
            tres.exitcode, tres.guest_uid, tres.guest_gid,
            tres.scontext[0] ? tres.scontext : "-",
            tres.chan_used, (unsigned long long)tres.steps);
    /* EXTERNAL-REPORT-BUGS p1: 实际 init 执行验收面。session
     * 真跑过 (steps/退出码/uid 为据) 才 executed=1; setup
     * 失败 trc!=0 且 steps=0 时 executed=0 result=failed,
     * 不以 stage=complete 账本 (exec 前落) 冒充已启动。 */
    fprintf(stderr,
            "rootfs-boot: stage=init-exec exec=%s executed=%d "
            "result=%s exit=%d uid=%d steps=%llu "
            "interactive_input=%zu acceptance=init-exec\n",
            bi.init, (trc == 0 || tres.steps) ? 1 : 0,
            trc ? "failed" : "ok", tres.exitcode,
            tres.guest_uid, (unsigned long long)tres.steps,
            input_len);
    uk_persist_unbind_rootfs(k, bound);
    if (trc) {
        snprintf(err, errcap, "rootfs-boot: %s", tres.err);
        return -1;
    }
    return tres.exitcode;
}
