/* uk_persist.inc — 持久文件系统 overlay 上层 (batch-080 方案 3+1,
 * batch-046 包管理面): rootfs 只读下层 + 宿主目录可写上层。
 * 由 ukernel.c 在 uk_f_slice.inc 之前 #include (同一翻译单元)。
 * GPL-3.0-or-later, 原创实现 (overlay/whiteout 借 Linux 语义不抄代码)。
 *
 * 布局 (宿主目录由 --persist-dir 或环境变量 UK_PERSIST_DIR 指定;
 * JNI terminal 会话未显式指定时按 rootfs 派生 sibling
 * <rootfs>.uk-persist 自动绑定, 见 uk_persist_bind_rootfs,
 * UK_PERSIST_DIR=off 显式关闭; 非 terminal 运行未指定时本层
 * 关闭, memfs 行为不变, 仅会话内 whiteout 仍生效):
 *   <dir>/upper/<guest路径>     上层真实文件/目录/符号链接
 *   <dir>/whiteout/<guest路径>.ukwh  删除下层文件的 whiteout 标记
 *   <dir>/meta/<guest路径>.ukmeta    元数据旁路 (mode/uid/gid/mtime,
 *                              宿主存不下的 guest 属主/setuid 在此)
 *   <dir>/.uk-persist           标记文件 (工厂重置只清三棵子树)
 *
 * 语义:
 * - 写穿透: guest 写/copy-up/rename/unlink/mkdir/symlink/chmod 等
 *   变更当场落上层; 文件内容经同目录临时文件 + fsync + rename +
 *   fsync 父目录原子落盘 (dpkg status 写临时/fsync/rename/fsync
 *   目录序列每步落宿主对应操作, 崩溃后要么旧要么新)。
 * - 上层优先: memfs 上层条目遮蔽 rootfs 下层同名文件 (读打开/
 *   stat/access/目录列举/exec 一致); whiteout 遮蔽下层且重启
 *   不复活; 删上层文件且下层存在时自动立 whiteout。
 * - 重启保留: 会话开始 (首次 syscall 前) 把 upper 装入 memfs、
 *   whiteout 装入会话表; 工厂重置 (--persist-reset) 单独清上层,
 *   与重启保留严格分开 (batch-080 §4)。
 * - fsync/fdatasync/sync/syncfs: 先 flush 全部变更再 fsync 上层,
 *   不假装成功; 写回失败记 errseq (fsync 报告点如实报 errno)。
 * - 配额: UK_PERSIST_QUOTA_MB 显式上限; 未设时按宿主上层目录
 *   statvfs 可用空间 (内存线收口, 旧默认 512MiB 卡 apt/dpkg
 *   大闭包), statfs 报 guest 配额视图; 超限写回失败记 ENOSPC
 *   errseq 并响亮计数, 不假成功。
 *
 * 第十九阶段 A: memfs 动态扩容 (单文件 UK_FILE_MAX=256MiB,
 * 文件数 1024) 后本层即宿主后备: 上层大文件装入/copy-up 不再
 * 8KiB 截断; 写穿透对 >1MiB 文件节流 (增长满 1MiB 才落盘,
 * 避免 apt lists 逐块写平方级全量重写), fsync/flush/close/
 * rename 强制落盘, 崩溃语义同真 fs (未 fsync 的尾部可丢)。
 *
 * 诚实限制 (继承 memfs 载体, 本层不冒充突破):
 * - 上层装入受 UK_NFILE=8192 / UK_FILE_MAX 约束: 超限的上层
 *   文件加载时跳过并响亮计数 (不截断冒充)。
 * - hardlink 为 memfs 副本语义 (linkat 复制内容), 上层各存一份,
 *   nlink/ino 呈现不保证同 inode (batch-080 §3 未完全落地)。
 * - opaque 目录未建模: 删下层目录只立该目录 whiteout, 其下层
 *   子项经路径直达仍可能可见 (目录列举已过滤 whiteout 项)。
 * - /proc /sys /dev 与 socket/设备节点不持久化 (真 fs 语义同理)。
 * - 单实例全局状态 (与既有输出 sink/JNI 全局锁模型一致);
 *   k_zero 复位会话表, 下一会话重新装入上层 (重启语义)。
 */

/* 前置声明: 定义在 uk_f_slice.inc (本文件之后 include) */
static int uk_host_resolve(uk_kernel *k, const char *guest, char *out,
                           size_t cap, int follow_final);
static void uk_memfs_path(uk_kernel *k, const char *guest, char *out,
                          size_t cap);
static uk_proc *uk_cur_proc(uk_kernel *k);

#define UK_PERSIST_MAXPATH UK_PATH_CAP /* phase25 同 guest 路径上限 */
#define UK_PERSIST_NTRACK 1024 /* dpkg info + apt lists 文件面 */
#define UK_PERSIST_NWH 512

static char uk_persist_dir[448];     /* 空 = 未指定 (层关闭) */
static int uk_persist_loaded;        /* 本会话已装入上层 */
static int uk_persist_load_failed;   /* 装入失败已响亮报告, 不重试刷屏 */
static uint64_t uk_persist_used;     /* 上层内容字节账本 (配额) */
static uint64_t uk_persist_writes;   /* 落盘次数 (诊断) */
static uint64_t uk_persist_errors;  /* 写回失败次数 (响亮计数) */
static uint64_t uk_persist_skipped;  /* 加载跳过 (超限/超表) 计数 */
static unsigned uk_persist_tmp_ctr;

/* 会话 whiteout 表 (memfs 路径; persist 关闭时仅会话内生效) */
static char uk_wh_paths[UK_PERSIST_NWH][UK_PERSIST_MAXPATH];
/* linux_kernel phase28: whiteout 挂载内容盖章 (同 uk_file
 * mnt_id/mnt_below_id 口径), 子 ns 私有挂载内外 whiteout
 * 互不遮蔽对方视图。 */
static uint32_t uk_wh_mnt_id[UK_PERSIST_NWH];
static uint32_t uk_wh_below_id[UK_PERSIST_NWH];
static int uk_wh_n;

/* 已落盘条目跟踪: 内容哈希+元数据未变则跳过重复写穿透 */
typedef struct {
    int used;
    char path[UK_PERSIST_MAXPATH];
    uint64_t hash;
    uint32_t mode, uid, gid, len;
    uint32_t rdev; /* phase74: 节点 dev_t 跟踪 (meta 同源) */
    int64_t mtime_s, mtime_ns;
    char label[96]; /* phase20 策略线: guest 标签 (meta 旁路同源) */
    int64_t last_ms; /* P0 apt: 上次落盘墙钟, 写穿透节流 */
} uk_persist_track;
static uk_persist_track uk_persist_tracks[UK_PERSIST_NTRACK];

static int uk_persist_active(void) { return uk_persist_dir[0] != 0; }

/* 不持久化的路径: 合成文件系统与根 */
static int uk_persist_excluded(const char *mpath) {
    if (!strcmp(mpath, "/")) return 1;
    if (!strcmp(mpath, "/proc") || !strncmp(mpath, "/proc/", 6)) return 1;
    if (!strcmp(mpath, "/sys") || !strncmp(mpath, "/sys/", 5)) return 1;
    if (!strcmp(mpath, "/dev") || !strncmp(mpath, "/dev/", 5)) return 1;
    if (strstr(mpath, "/.uk-tmpfile-")) return 1; /* O_TMPFILE 匿名 */
    if (mpath[0] == '\001') return 1; /* phase32 mount shadow 隐藏树 */
    return 0;
}
/* distro phase32: memfs 路径是否在活跃挂载点下 (含挂载点本身)。
 * 挂载期内容 (tmpfs/bind copy-up) 不是 overlay 上层, 不落盘、
 * 不删上层、不立持久 whiteout; 否则 umount 后上层被挂载期
 * 内容污染/下层被误删。memfs 路径含 chroot 前缀, 两形都查。 */
static int uk_persist_under_mount(uk_kernel *k, const char *mpath) {
    uk_proc *p = uk_cur_proc(k);
    int i;
    for (i = 0; i < UK_NMOUNT; i++) {
        char joined[UK_PATH_CAP];
        size_t gl;
        if (!k->mounts[i].used) continue;
        gl = strlen(k->mounts[i].guest);
        if (!strncmp(mpath, k->mounts[i].guest, gl) &&
            (mpath[gl] == '/' || mpath[gl] == 0))
            return 1;
        if (strcmp(p->root_prefix, "/")) {
            if (snprintf(joined, sizeof(joined), "%s%s",
                         p->root_prefix, k->mounts[i].guest)
                >= (int)sizeof(joined))
                continue;
            gl = strlen(joined);
            if (!strncmp(mpath, joined, gl) &&
                (mpath[gl] == '/' || mpath[gl] == 0))
                return 1;
        }
    }
    return 0;
}
static int uk_persist_type_excluded(uint32_t mode) {
    uint32_t t = mode & 0170000u;
    /* distro phase74: char/block/FIFO 节点 meta-only 落盘
     * (不在公有上层造宿主设备节点冒充, 装载按 meta 重建);
     * socket 是运行时对象, 重启失效同真 fs, 仍排除。 */
    return t == 0140000u;
}
static int uk_persist_is_node(uint32_t mode) {
    uint32_t t = mode & 0170000u;
    return t == 0020000u || t == 0060000u || t == 0010000u;
}

static uint64_t uk_persist_hash(const uint8_t *data, uint32_t len) {
    uint64_t h = 1469598103934665603ull;
    uint32_t i;
    for (i = 0; i < len; i++) { h ^= data[i]; h *= 1099511628211ull; }
    return h ^ len;
}

static uint64_t uk_persist_quota(void) {
    const char *e = getenv("UK_PERSIST_QUOTA_MB");
    struct statvfs sv;
    uint64_t avail;
    if (e && *e) {
        long mb = strtol(e, NULL, 10);
        if (mb > 0) return (uint64_t)mb << 20;
    }
    /* 未显式设配额: 上层已用 + 宿主可用空间 (statvfs 真读,
     * 不假造); 读不到时回退 2GiB 档仍远超旧 512MiB。 */
    if (uk_persist_dir[0] && statvfs(uk_persist_dir, &sv) == 0) {
        avail = (uint64_t)sv.f_bavail * (uint64_t)sv.f_frsize;
        return uk_persist_used + avail;
    }
    return 2048ull << 20;
}

/* host 路径拼装: <dir>/<tree><mpath>[suffix]; 返回 0 成功 */
static int uk_persist_host(char *out, size_t cap, const char *tree,
                           const char *mpath, const char *suffix) {
    /* v707: 上层在公有目录时 guest 分量编码落宿主 (冒号等),
     * 装入枚举解码回原名, 全链一致。 */
    char enc[1024];
    int n;
    if (uk_host_public(uk_persist_dir)) {
        if (uk_name_encode_path(mpath, enc, sizeof(enc))) return -1;
        mpath = enc;
    }
    n = snprintf(out, cap, "%s/%s%s%s", uk_persist_dir, tree, mpath,
                 suffix ? suffix : "");
    return (n < 0 || (size_t)n >= cap) ? -1 : 0;
}

/* 路径是否在持久目录之下 (不含持久目录本身): 之下的组件是
 * guest 可影响的上层树, 父目录符号链接绝不跟随 (防逃逸:
 * guest 建 /root/esc -> 宿主目录后经链接写, 上层父组件 esc
 * 是符号链接, 跟随即写出上层)。持久目录之上的宿主祖先
 * (如 /data/user/0 -> /data/data) 是宿主布局, 不在此限。 */
static int uk_persist_under_dir(const char *path) {
    size_t len = strlen(uk_persist_dir);
    return len && !strncmp(path, uk_persist_dir, len) &&
           path[len] == '/';
}
/* host 文件父链在持久目录之下的组件须为真目录 (非符号链接)。
 * 缺失组件不算逃逸 (后续 unlink/rename 自会 ENOENT); 存在但
 * 是符号链接/非目录即拒绝。删除/迁移类宿主操作前置检查。 */
static int uk_persist_parent_ok(const char *hostfile) {
    char buf[1024];
    size_t i, len = strlen(hostfile);
    char *sl;
    if (len >= sizeof(buf)) return 0;
    memcpy(buf, hostfile, len + 1);
    sl = strrchr(buf, '/');
    if (!sl || sl == buf) return 1;
    *sl = 0;
    len = strlen(buf);
    for (i = 1; i <= len; i++) {
        if (buf[i] == '/' || buf[i] == 0) {
            char save = buf[i];
            struct stat st;
            buf[i] = 0;
            if (uk_persist_under_dir(buf) && lstat(buf, &st) == 0 &&
                (S_ISLNK(st.st_mode) || !S_ISDIR(st.st_mode))) {
                buf[i] = save;
                return 0;
            }
            buf[i] = save;
        }
    }
    return 1;
}

/* mkdir -p 宿主目录 (path 为目录本身); 已存在为目录即成功。
 * 持久目录之下的组件若已是符号链接/非目录, 响亮失败不跟随
 * (防逃逸, 见 uk_persist_under_dir)。 */
static int uk_persist_mkdir_p(const char *path) {
    char buf[1024];
    size_t i, len = strlen(path);
    struct stat st;
    if (len >= sizeof(buf)) return -1;
    memcpy(buf, path, len + 1);
    for (i = 1; i <= len; i++) {
        if (buf[i] == '/' || buf[i] == 0) {
            char save = buf[i];
            buf[i] = 0;
            if (mkdir(buf, 0700) && errno != EEXIST) return -1;
            if (uk_persist_under_dir(buf) &&
                (lstat(buf, &st) || S_ISLNK(st.st_mode) ||
                 !S_ISDIR(st.st_mode)))
                return -1;
            buf[i] = save;
        }
    }
    if (uk_persist_under_dir(path))
        return (lstat(path, &st) == 0 && !S_ISLNK(st.st_mode) &&
                S_ISDIR(st.st_mode)) ? 0 : -1;
    return (stat(path, &st) == 0 && S_ISDIR(st.st_mode)) ? 0 : -1;
}

/* 确保 host 文件的父目录存在 */
static int uk_persist_parent_p(const char *hostfile) {
    char buf[1024];
    char *sl;
    if (strlen(hostfile) >= sizeof(buf)) return -1;
    snprintf(buf, sizeof(buf), "%s", hostfile);
    sl = strrchr(buf, '/');
    if (!sl || sl == buf) return 0;
    *sl = 0;
    return uk_persist_mkdir_p(buf);
}

static void uk_persist_fsync_dir_of(const char *hostfile) {
    char buf[1024];
    char *sl;
    int fd;
    if (strlen(hostfile) >= sizeof(buf)) return;
    snprintf(buf, sizeof(buf), "%s", hostfile);
    sl = strrchr(buf, '/');
    if (!sl) return;
    if (sl == buf) sl[1] = 0; else *sl = 0;
    fd = open(buf, O_RDONLY);
    if (fd >= 0) { (void)fsync(fd); close(fd); }
}

/* 原子写宿主文件: 同目录临时 + fsync + rename + fsync 父目录 */
static int uk_persist_write_atomic(const char *host, const uint8_t *data,
                                   size_t len, uint32_t perm) {
    char tmp[800];
    int fd;
    size_t off = 0;
    if (uk_persist_parent_p(host)) return -1;
    snprintf(tmp, sizeof(tmp), "%s.uktmp-%ld-%u", host, (long)getpid(),
             ++uk_persist_tmp_ctr);
    fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0) return -1;
    while (off < len) {
        ssize_t w = write(fd, data + off, len - off);
        if (w <= 0) { close(fd); unlink(tmp); return -1; }
        off += (size_t)w;
    }
    /* apt phase2: 去逐文件 fsync+目录 fsync (dpkg 数千文件
     * 解包被 fsync 拖死); rename 原子性保留, 持久性由
     * flush/exit 全量写回 + 宿主页缓存兜底。 */
    if (fchmod(fd, (mode_t)(perm & 07777))) {
        close(fd); unlink(tmp); return -1;
    }
    if (close(fd)) { unlink(tmp); return -1; }
    if (rename(tmp, host)) { unlink(tmp); return -1; }
    return 0;
}

/* ---- whiteout 会话表 ---- */
static int uk_wh_index(const char *mpath) {
    int i;
    for (i = 0; i < uk_wh_n; i++)
        if (!strcmp(uk_wh_paths[i], mpath)) return i;
    return -1;
}
static void uk_wh_add(uk_kernel *k, const char *mpath) {
    if (uk_wh_index(mpath) >= 0) return;
    if (uk_wh_n >= UK_PERSIST_NWH) {
        fprintf(stderr, "ukernel: persist whiteout table full, %s "
                        "not recorded (loud)\n", mpath);
        uk_persist_errors++;
        return;
    }
    snprintf(uk_wh_paths[uk_wh_n], UK_PERSIST_MAXPATH, "%s", mpath);
    if (k) uk_mnt_stamp(k, mpath, &uk_wh_mnt_id[uk_wh_n],
                        &uk_wh_below_id[uk_wh_n]);
    else uk_wh_mnt_id[uk_wh_n] = uk_wh_below_id[uk_wh_n] = 0;
    uk_wh_n++;
}
static void uk_wh_remove(const char *mpath) {
    int i = uk_wh_index(mpath);
    if (i < 0) return;
    uk_wh_n--;
    if (i != uk_wh_n) {
        memcpy(uk_wh_paths[i], uk_wh_paths[uk_wh_n], UK_PERSIST_MAXPATH);
        uk_wh_mnt_id[i] = uk_wh_mnt_id[uk_wh_n];
        uk_wh_below_id[i] = uk_wh_below_id[uk_wh_n];
    }
}
/* guest 路径是否被 whiteout 遮蔽 (含祖先目录 whiteout)。
 * lk28: 只认当前 ns 视图内盖章 whiteout; shadow 改名隐藏
 * 者在隐藏挂载不 live 的 ns 按原路径认 (父 ns 下层遮蔽
 * 不因子的私有挂载失效), live 的 ns 不认。 */
static int uk_persist_whiteouted(uk_kernel *k, const char *guest) {
    char mpath[UK_PATH_CAP];
    int i;
    uk_memfs_path(k, guest, mpath, sizeof(mpath));
    for (i = 0; i < uk_wh_n; i++) {
        const char *wp = uk_wh_paths[i];
        size_t len;
        if (wp[0] == '\001') {
            const char *p = wp + 1;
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
            wp = p;
        }
        len = strlen(wp);
        if (strcmp(mpath, wp) &&
            (strncmp(mpath, wp, len) || mpath[len] != '/'))
            continue;
        if (uk_mnt_stamp_visible(k, wp, uk_wh_mnt_id[i],
                                 uk_wh_below_id[i]))
            return 1;
    }
    return 0;
}

/* ---- 跟踪表 ---- */
static uk_persist_track *uk_persist_track_find(const char *mpath) {
    int i;
    for (i = 0; i < UK_PERSIST_NTRACK; i++)
        if (uk_persist_tracks[i].used &&
            !strcmp(uk_persist_tracks[i].path, mpath))
            return &uk_persist_tracks[i];
    return NULL;
}
static void uk_persist_track_drop(const char *mpath) {
    uk_persist_track *t = uk_persist_track_find(mpath);
    if (t) {
        if (uk_persist_used >= t->len) uk_persist_used -= t->len;
        else uk_persist_used = 0;
        t->used = 0;
    }
}

/* memfs 路径对应的下层是否存在 (whiteout 判定用) */
static int uk_persist_lower_exists(uk_kernel *k, const char *mpath) {
    char guest[UK_PATH_CAP], host[512];
    uk_proc *p = uk_cur_proc(k);
    size_t rl = strlen(p->root_prefix);
    struct stat st;
    if (rl > 1 && !strncmp(mpath, p->root_prefix, rl) && mpath[rl] == '/')
        snprintf(guest, sizeof(guest), "%s", mpath + rl);
    else
        snprintf(guest, sizeof(guest), "%s", mpath);
    if (uk_host_resolve(k, guest, host, sizeof(host), 0) == 0 &&
        lstat(host, &st) == 0)
        return 1;
    /* linux_kernel phase9: pivot 后经 put_old 删旧根 lower 时
     * mpath 为旧根树路径 (/etc/gone), 上行按新根视图解析
     * (/new/etc/gone) 恒不存在, whiteout 不立、跨会话复活。
     * mpath 落 guest_base (旧根) 树内时直查 rootfs 下层。 */
    { int i;
      for (i = 0; i < UK_NMOUNT; i++) {
          const char *gb;
          size_t gl;
          if (!k->mounts[i].used || !k->mounts[i].guest_base[0])
              continue;
          gb = k->mounts[i].guest_base; gl = strlen(gb);
          if (strcmp(gb, "/") &&
              (strncmp(mpath, gb, gl) ||
               !(mpath[gl] == '/' || mpath[gl] == 0)))
              continue;
          if (!k->rootfs_host[0]) return 0;
          { char enc[1024]; const char *mp = mpath;
            if (uk_host_public(k->rootfs_host)) {
                if (uk_name_encode_path(mpath, enc, sizeof(enc)))
                    return 0;
                mp = enc;
            }
            if (snprintf(host, sizeof(host), "%s%s",
                         k->rootfs_host, mp) >= (int)sizeof(host))
                return 0; }
          return lstat(host, &st) == 0;
      } }
    return 0;
}

/* phase20 策略线: guest 标签解析。已打标 (meta 读回/显式) 保持;
 * 未打标按 guest 策略 filecon 最长前缀同源推导 (copy-up 落标);
 * guest 策略 absent 时 "-" 如实登记, 不伪造标签。 */
static const char *uk_persist_guest_label(uk_kernel *k, uk_file *f) {
    if (f->guest_label[0]) return f->guest_label;
    if (k->guest_pol) {
        uint32_t ctx = uk_label_for_path_c(k->guest_pol, f->path);
        snprintf(f->guest_label, sizeof(f->guest_label), "%s",
                 uk_ctx_name_c(k->guest_pol, ctx));
        return f->guest_label;
    }
    return "-";
}

/* 元数据旁路写: mode/uid/gid/mtime/label 一行文本, 原子落盘。
 * label = guest 策略标签 side-metadata (whiteout 删除 meta 即清标,
 * rename 迁移 meta 后按新路径重推导, 见 uk_persist_rename)。 */
static int uk_persist_write_meta(uk_kernel *k, uk_file *f) {
    char host[1024], text[512];
    int n;
    if (uk_persist_host(host, sizeof(host), "meta", f->path, ".ukmeta"))
        return -1;
    /* phase73 机制线清单 3: sehash 随 meta 落盘 (restorecon -D
     * 目录摘要重启保留; 旧 meta 无 sehash 读回为空不伪造) */
    n = snprintf(text, sizeof(text),
                 "mode=%o uid=%u gid=%u mtime=%lld.%09lld label=%s%s%s"
                 " rdev=%u\n",
                 f->mode, f->uid, f->gid,
                 (long long)f->mtime_s, (long long)f->mtime_ns,
                 uk_persist_guest_label(k, f),
                 f->sehash[0] ? " sehash=" : "",
                 f->sehash[0] ? f->sehash : "",
                 f->rdev); /* phase74: 节点 dev_t 随 meta 落盘 */
    return uk_persist_write_atomic(host, (const uint8_t *)text,
                                   (size_t)n, 0600);
}

/* phase30 机制线清单 3: restorecon apply VFS sink 注册接线。
 * sink 落标 = memfs guest_label + persist meta (persist 未开只落
 * 内存标); meta 写失败记 sink_failed 继续, 永不阻断 (allow-only)。
 * phase31: filecon 表全 mode 入表 (uk_pathlabel mode 0 exact/
 * 1 prefix/2 suffix/3 regex 映射 UK_FC_*), 与 uk_label_for_path_c
 * 推导面同口径; skipped 只计未知 mode (正常策略为 0)。guest
 * 策略 absent 返回 -1 登记, 调用方响亮报 absent 不伪造。 */
static int uk_restorecon_vfs_sink(void *ctx, const char *path,
                                  const char *target_ctx) {
    uk_kernel *k = (uk_kernel *)ctx;
    int32_t fi = uk_file_find(k, path);
    if (fi < 0) return 1;
    snprintf(k->files[fi].guest_label,
             sizeof(k->files[fi].guest_label), "%s", target_ctx);
    if (uk_persist_active() && !uk_persist_excluded(path))
        return uk_persist_write_meta(k, &k->files[fi]) ? 1 : 0;
    return 0;
}
/* phase62 机制线清单 3: guest restorecon 命令面路径过滤。
 * roots 为已归一的 guest 绝对路径 (无尾斜杠, "/" 除外);
 * recursive=0 只打 root 本身条目, =1 含全部后代 (root="/"
 * 即全树)。root 不在 memfs、无后代且 rootfs 下层亦无此路径
 * 计 missing (调用方报 No such file, 不伪造); root 只在
 * rootfs 下层 (无 memfs 条目) 不计 missing; phase66 清单 3
 * 余面: 下层条目 copy-up 到 memfs 上层后落显式标 (与
 * chmod/rename 下层 copy-up 同源 uk_overlay_copyup, 内容/
 * mode/属主随 copy-up 保留, persist 开时 sink 写 meta);
 * 只 copy-up filecon 命中的条目 (无命中不为打标复制文件,
 * 下层无命中不计 unmatched 同旧口径); dry 不 copy-up,
 * 下层命中条目作虚拟条目入 plan 预览 changed/-o 清单;
 * phase69 清单 3 余面: 递归走下层树改动态扩容 (栈/
 * 命中表按需倍增, 不再固定 4096 条截断大树; 此前
 * -R 大树超 4096 访问即整棵子树漏打且 skipped 只计
 * 弹出/未入栈条目、子孙不计数); 命中收集上限对齐
 * memfs 容量 UK_NFILE (plan 数组同界), 超限命中计
 * copyup_skipped 且继续走完使计数准确; 访问 sanity
 * 上限 1<<20 防病态 rootfs 无界走树, 触限时栈内
 * 余项一并计 skipped (其子孙未走, 登记); 特殊文件/
 * 超 UK_FILE_MAX/copy-up 失败计 copyup_skipped 响亮
 * 登记, 永不阻断 guest。
 * phase70 清单 3 余面: 下层走树访问去重 (此前命中
 * 去重为 lower_m 线性扫描且只护命中收集, 重叠 roots
 * 下层条目重复走树, 特殊文件 copyup_skipped 与排除
 * excluded 重复计数); 现以归一 mpath 为键的开放
 * 寻址哈希访问集 (FNV-1a, 负载 >70% 倍增重哈希),
 * 同一下层条目只走一次, 命中/排除/skipped 各计
 * 一次, 命中线性扫描移除。
 * verbose 回调逐条报 changed (dry 亦报), old 无标为 NULL。
 * roots=NULL 全树 (phase30 env 触发口径不变)。
 * phase63 清单 3 余面: excl 为已归一 guest 排除路径 (条目
 * 等于或位于其下即跳过并计 excluded, 不落标); force=1 时
 * 已一致条目亦重打 (计 changed/applied, verbose 同报),
 * 对应真工具 -F 强制重置 (跟随根符号链接由调用方先解析)。 */
typedef void (*uk_restorecon_verbose_fn)(void *ctx, const char *path,
                                         const char *old_ctx,
                                         const char *new_ctx);
/* phase66: 定义在本文件后段 (overlay copy-up) */
static int32_t uk_overlay_copyup(uk_kernel *k, const char *guest,
                                 const char *mpath);
/* phase70: 下层走树访问集 (归一 mpath 为键, 开放寻址
 * 线性探查; 空槽以首字节 NUL 标记, mpath 恒非空) */
typedef struct {
    char (*slots)[UK_PATH_CAP];
    uint32_t cap, n;
} uk_path_seen;
static uint32_t uk_path_seen_hash(const char *path) {
    uint32_t h = 2166136261u;
    while (*path) {
        h ^= (uint8_t)*path++;
        h *= 16777619u;
    }
    return h;
}
/* 已访问回 1; 否则登记并回 0 */
static int uk_path_seen_add(uk_path_seen *s, const char *path) {
    uint32_t mask, i;
    if (!s->slots || (s->n + 1) * 10 > s->cap * 7) {
        uint32_t ncap = s->cap ? s->cap * 2 : 1024, j;
        char (*nslots)[UK_PATH_CAP] =
            (char (*)[UK_PATH_CAP])xmalloc(
                sizeof(*nslots) * ncap);
        for (j = 0; j < s->cap; j++) {
            if (!s->slots[j][0]) continue;
            i = uk_path_seen_hash(s->slots[j]) & (ncap - 1);
            while (nslots[i][0]) i = (i + 1) & (ncap - 1);
            memcpy(nslots[i], s->slots[j], UK_PATH_CAP);
        }
        free(s->slots);
        s->slots = nslots;
        s->cap = ncap;
    }
    mask = s->cap - 1;
    i = uk_path_seen_hash(path) & mask;
    while (s->slots[i][0]) {
        if (!strcmp(s->slots[i], path)) return 1;
        i = (i + 1) & mask;
    }
    snprintf(s->slots[i], UK_PATH_CAP, "%s", path);
    s->n++;
    return 0;
}
static int uk_restorecon_root_hit(const char *root, const char *path,
                                  int recursive) {
    size_t rl = strlen(root);
    if (!strcmp(root, path)) return 1;
    if (!recursive) return 0;
    if (rl == 1 && root[0] == '/') return path[0] == '/';
    return !strncmp(path, root, rl) && path[rl] == '/';
}
/* phase73 -x 挂载身份: mounts.guest 为 guest 路径, 条目为
 * memfs 路径 (chroot 前缀); 先按 memfs 路径查, 空且有前缀
 * 时剥前缀按 guest 路径再查, 比较口径一致即可。 */
static void uk_restorecon_mount_id(uk_kernel *k, const char *mpath,
                                   char *out, size_t cap) {
    uk_proc *p = uk_cur_proc(k);
    size_t rl;
    uk_mount_id(k, mpath, out, cap);
    if (out[0] || !p) return;
    rl = strlen(p->root_prefix);
    if (rl > 1 && !strncmp(mpath, p->root_prefix, rl) &&
        (mpath[rl] == '/' || mpath[rl] == 0))
        uk_mount_id(k, mpath[rl] ? mpath + rl : "/", out, cap);
}
/* phase72: ctx_mode 0 只改 type/1 -U user+role+type/2 -F 全量;
 * digest_mode 0 无/1 -D 摘要命中跳过该 root 并在成功后存摘要/
 * 2 -I 不跳过强制检查并更新摘要 (仅 recursive roots 目录,
 * 摘要为 filecon 表 SHA-256 hex 存 uk_file.sehash 会话内);
 * pat_total/pat_unmatched 出 -W 模式统计 (未被任一条目选中
 * 的 filecon 数)。 */
static int uk_restorecon_vfs_apply_paths(
        uk_kernel *k, int dry_run, uk_restorecon_stats *stats,
        uint32_t *skipped_pats, const char *const *roots,
        uint32_t nroots, int recursive, uint32_t *missing,
        const char *const *excl, uint32_t nexcl, int force,
        uint32_t *excluded,
        uk_restorecon_verbose_fn verbose, void *verbose_ctx,
        uint32_t *copyup_out, uint32_t *copyup_skipped_out,
        int ctx_mode, int digest_mode, uint32_t *pat_total,
        uint32_t *pat_unmatched, uint32_t *digest_skipped,
        uint32_t *digest_stored, int skip_hard, int one_fs,
        uint32_t *hard_skipped, uint32_t *xdev_skipped) {
    uk_filecon_ent *tab;
    const char **paths, **cur, **out;
    char (*mroots)[UK_PATH_CAP] = NULL;
    char (*mexcl)[UK_PATH_CAP] = NULL;
    char (*lower_m)[UK_PATH_CAP] = NULL; /* phase66 下层命中 */
    uk_restorecon_stats st;
    uint32_t i, j, ntab = 0, n = 0, skipped = 0, miss = 0;
    uint32_t nexcluded = 0, nlower = 0;
    uint32_t ncopyup = 0, ncopyup_skipped = 0;
    uint8_t *root_skip = NULL; /* phase72 digest 命中 root */
    char spec_digest[65] = "";
    uint32_t ndigest_skipped = 0, ndigest_stored = 0;
    /* phase73 机制线清单 3: -j 硬链接跳过 (下层宿主 nlink>1
     * 普通文件不 copy-up/不落标; memfs 硬链接为副本语义
     * nlink 恒 1 不在此面, 登记), -x 不跨挂载 (条目挂载
     * 身份 uk_mount_id 与命中 root 不同即跳过, root 本身
     * 为挂载点时其子树同身份照常; 下层走树在异挂载目录
     * 处剪枝计 1)。跳过只计数, 永不阻断 (只放行)。 */
    uint32_t nhard_skipped = 0, nxdev_skipped = 0;
    char (*root_mid)[UK_PATH_CAP] = NULL;
    if (!k->guest_pol) return -1;
    if (roots && nroots) {
        mroots = (char (*)[UK_PATH_CAP])xmalloc(
            sizeof(*mroots) * nroots);
        for (j = 0; j < nroots; j++)
            uk_memfs_path(k, roots[j], mroots[j], UK_PATH_CAP);
        if (one_fs) {
            root_mid = (char (*)[UK_PATH_CAP])xmalloc(
                sizeof(*root_mid) * nroots);
            for (j = 0; j < nroots; j++)
                uk_restorecon_mount_id(k, mroots[j], root_mid[j],
                                       UK_PATH_CAP);
        }
    }
    if (excl && nexcl) {
        mexcl = (char (*)[UK_PATH_CAP])xmalloc(
            sizeof(*mexcl) * nexcl);
        for (j = 0; j < nexcl; j++)
            uk_memfs_path(k, excl[j], mexcl[j], UK_PATH_CAP);
    }
    tab = (uk_filecon_ent *)xmalloc(sizeof(*tab) *
          (k->guest_pol->npath ? k->guest_pol->npath : 1));
    for (i = 0; i < k->guest_pol->npath; i++) {
        const uk_pathlabel *q = &k->guest_pol->paths[i];
        static const uint8_t fc_mode[4] = {UK_FC_EXACT, UK_FC_PREFIX,
                                           UK_FC_SUFFIX, UK_FC_REGEX};
        if (q->mode > 3) { skipped++; continue; }
        tab[ntab].pat = q->pat;
        tab[ntab].ctx = uk_ctx_name_c(k->guest_pol, q->ctx);
        tab[ntab].mode = fc_mode[q->mode];
        ntab++;
    }
    if (digest_mode && recursive && mroots) {
        uk_sha256_ctx dc; uint8_t dd[32];
        uk_sha256_init(&dc);
        for (i = 0; i < ntab; i++) {
            char mb[16];
            int ml = snprintf(mb, sizeof(mb), "%u", tab[i].mode);
            uk_sha256_update(&dc, (const uint8_t *)mb, (size_t)ml + 1);
            uk_sha256_update(&dc, (const uint8_t *)tab[i].pat,
                             strlen(tab[i].pat) + 1);
            uk_sha256_update(&dc, (const uint8_t *)tab[i].ctx,
                             strlen(tab[i].ctx) + 1);
        }
        uk_sha256_final(&dc, dd);
        uk_hex(dd, 32, spec_digest);
        root_skip = (uint8_t *)xmalloc(nroots ? nroots : 1);
        memset(root_skip, 0, nroots ? nroots : 1);
        if (digest_mode == 1) {
            for (j = 0; j < nroots; j++) {
                int32_t fi = uk_file_find(k, mroots[j]);
                if (fi >= 0 &&
                    (k->files[fi].mode & 0170000u) == 0040000u &&
                    k->files[fi].sehash[0] &&
                    !strcmp(k->files[fi].sehash, spec_digest)) {
                    root_skip[j] = 1;
                    ndigest_skipped++;
                }
            }
        }
    }
    if (mroots) {
        /* phase66: 走 rootfs 下层树收集 memfs 缺失且 filecon
         * 命中的条目; 非 dry 当场 copy-up (随后收集循环自然
         * 纳入落标), dry 留作虚拟条目预览。phase69: 栈与
         * 命中表动态倍增 (初 256), 命中上限 UK_NFILE,
         * 访问 sanity 上限 1<<20。 */
        uint32_t stack_cap = 256, lower_cap = 256;
        char (*stack)[UK_PATH_CAP] = (char (*)[UK_PATH_CAP])
            xmalloc(sizeof(*stack) * stack_cap);
        char (*lower_g)[UK_PATH_CAP] = (char (*)[UK_PATH_CAP])
            xmalloc(sizeof(*lower_g) * lower_cap);
        uint32_t sp = 0, visited = 0;
        uk_path_seen seen;
        memset(&seen, 0, sizeof(seen));
        lower_m = (char (*)[UK_PATH_CAP])
            xmalloc(sizeof(*lower_m) * lower_cap);
        for (j = 0; j < nroots; j++) {
            if (root_skip && root_skip[j]) continue;
            if (sp == stack_cap) {
                stack_cap *= 2;
                stack = (char (*)[UK_PATH_CAP])xrealloc(
                    stack, sizeof(*stack) * stack_cap);
            }
            snprintf(stack[sp++], UK_PATH_CAP, "%s", roots[j]);
        }
        while (sp) {
            char guest[UK_PATH_CAP], mpath[UK_PATH_CAP];
            char host[1024];
            struct stat lst;
            int ex = 0, inupper;
            snprintf(guest, sizeof(guest), "%s", stack[--sp]);
            if (++visited > (1u << 20)) {
                /* sanity 触限: 本条与栈内余项一并登记,
                 * 其子孙未走不冒充已计数 */
                ncopyup_skipped += 1 + sp;
                break;
            }
            uk_memfs_path(k, guest, mpath, sizeof(mpath));
            /* phase70: 重叠 roots 同一下层条目只走一次
             * (不重复下钻/计数; 上层/whiteout/排除状态
             * 走树期不变, 去重不改语义) */
            if (uk_path_seen_add(&seen, mpath)) continue;
            if (mexcl)
                for (j = 0; j < nexcl && !ex; j++)
                    ex = uk_restorecon_root_hit(mexcl[j], mpath, 1);
            inupper = uk_file_find(k, mpath) >= 0;
            if (ex) {
                if (!inupper) nexcluded++;
                continue; /* 排除子树不下钻 (同收集循环口径) */
            }
            if (one_fs && root_mid) {
                /* phase73 -x: 异挂载条目剪枝 (不下钻, 计 1;
                 * root 本身同身份不剪) */
                char mid[UK_PATH_CAP]; int same = 0;
                uk_restorecon_mount_id(k, mpath, mid, sizeof(mid));
                for (j = 0; j < nroots && !same; j++)
                    same = uk_restorecon_root_hit(mroots[j], mpath,
                                                  recursive) &&
                           !strcmp(mid, root_mid[j]);
                if (!same) { nxdev_skipped++; continue; }
            }
            if (uk_persist_whiteouted(k, guest)) continue;
            if (uk_host_resolve(k, guest, host, sizeof(host),
                                0) != 0 ||
                lstat(host, &lst) != 0)
                continue; /* 下层无此条目 (missing 面另计) */
            if (!inupper) {
                const char *pp[1], *cc[1], *oo[1];
                pp[0] = mpath; cc[0] = NULL;
                uk_restorecon_plan(tab, ntab, pp, cc, 1, oo);
                if (oo[0] != cc[0] && skip_hard &&
                    S_ISREG(lst.st_mode) && lst.st_nlink > 1)
                    nhard_skipped++; /* phase73 -j 不 copy-up */
                else if (oo[0] != cc[0]) { /* filecon 命中才 copy-up */
                    /* phase70: 访问集已保证 mpath 唯一,
                     * 命中表无重复, 不再线性扫描去重 */
                    {
                        if ((!S_ISREG(lst.st_mode) &&
                             !S_ISDIR(lst.st_mode) &&
                             !S_ISLNK(lst.st_mode)) ||
                            (S_ISREG(lst.st_mode) &&
                             lst.st_size > (off_t)UK_FILE_MAX) ||
                            nlower >= UK_NFILE)
                            /* phase69: 超 UK_NFILE 命中计
                             * skipped, 走树继续计数准确 */
                            ncopyup_skipped++;
                        else {
                            if (nlower == lower_cap) {
                                lower_cap *= 2;
                                lower_g = (char (*)[UK_PATH_CAP])
                                    xrealloc(lower_g,
                                        sizeof(*lower_g) *
                                        lower_cap);
                                lower_m = (char (*)[UK_PATH_CAP])
                                    xrealloc(lower_m,
                                        sizeof(*lower_m) *
                                        lower_cap);
                            }
                            snprintf(lower_g[nlower], UK_PATH_CAP,
                                     "%s", guest);
                            snprintf(lower_m[nlower], UK_PATH_CAP,
                                     "%s", mpath);
                            nlower++;
                        }
                    }
                }
            }
            if (recursive && S_ISDIR(lst.st_mode)) {
                DIR *d = opendir(host);
                struct dirent *de;
                if (!d) continue;
                while ((de = readdir(d)) != NULL) {
                    size_t gl;
                    if (!strcmp(de->d_name, ".") ||
                        !strcmp(de->d_name, ".."))
                        continue;
                    if (sp == stack_cap) {
                        stack_cap *= 2;
                        stack = (char (*)[UK_PATH_CAP])xrealloc(
                            stack, sizeof(*stack) * stack_cap);
                    }
                    { char gn[256];
                      if (uk_host_public(host))
                          uk_name_decode_comp(de->d_name, gn,
                                              sizeof(gn));
                      else snprintf(gn, sizeof(gn), "%s",
                                    de->d_name);
                      gl = strlen(guest);
                      if (gl + 1 + strlen(gn) >= UK_PATH_CAP) {
                          ncopyup_skipped++; continue;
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
        free(seen.slots);
        if (!dry_run) {
            for (j = 0; j < nlower; j++) {
                if (uk_overlay_copyup(k, lower_g[j],
                                      lower_m[j]) >= 0)
                    ncopyup++;
                else
                    ncopyup_skipped++;
            }
            nlower = 0; /* 已 copy-up, 收集循环纳入 */
        }
        free(lower_g);
    }
    paths = (const char **)xmalloc(sizeof(*paths) * UK_NFILE);
    cur = (const char **)xmalloc(sizeof(*cur) * UK_NFILE);
    out = (const char **)xmalloc(sizeof(*out) * UK_NFILE);
    for (i = 0; i < UK_NFILE; i++) {
        if (!k->files[i].used) continue;
        if (mroots) {
            int hit = 0, xhit = 0;
            for (j = 0; j < nroots && !hit; j++) {
                if (root_skip && root_skip[j]) continue;
                if (!uk_restorecon_root_hit(mroots[j],
                                            k->files[i].path,
                                            recursive))
                    continue;
                if (one_fs && root_mid) {
                    char mid[UK_PATH_CAP];
                    uk_restorecon_mount_id(k, k->files[i].path,
                                           mid, sizeof(mid));
                    if (strcmp(mid, root_mid[j])) {
                        xhit = 1; continue;
                    }
                }
                hit = 1;
            }
            if (!hit) {
                if (xhit) nxdev_skipped++; /* phase73 -x */
                continue;
            }
        }
        if (skip_hard &&
            (k->files[i].mode & 0170000u) == 0100000u) {
            /* phase73 -j: 上层条目下层宿主同名普通文件
             * nlink>1 即跳过 (copy-up 后硬链接身份在下层;
             * memfs 自建副本下层无同名不跳) */
            char host[1024]; struct stat hst;
            if (uk_host_resolve(k, k->files[i].path, host,
                                sizeof(host), 0) == 0 &&
                lstat(host, &hst) == 0 && S_ISREG(hst.st_mode) &&
                hst.st_nlink > 1) {
                nhard_skipped++; continue;
            }
        }
        if (mexcl) {
            int ex = 0;
            for (j = 0; j < nexcl && !ex; j++)
                ex = uk_restorecon_root_hit(mexcl[j],
                                            k->files[i].path, 1);
            if (ex) { nexcluded++; continue; }
        }
        paths[n] = k->files[i].path;
        cur[n] = k->files[i].guest_label[0]
               ? k->files[i].guest_label : NULL;
        n++;
    }
    if (dry_run) {
        /* phase66: 下层命中条目虚拟入 plan (cur 无显式标),
         * changed/-o 预览与非 dry copy-up 后同口径, 不落标
         * 不 copy-up 无副作用。 */
        for (j = 0; j < nlower && n < UK_NFILE; j++) {
            paths[n] = lower_m[j]; cur[n] = NULL; n++;
        }
        if (j < nlower) ncopyup_skipped += nlower - j;
    }
    if (mroots) {
        for (j = 0; j < nroots; j++) {
            int found = 0;
            if (root_skip && root_skip[j]) continue;
            char host[1024];
            for (i = 0; i < UK_NFILE && !found; i++)
                if (k->files[i].used)
                    found = uk_restorecon_root_hit(
                        mroots[j], k->files[i].path, 1);
            if (!found &&
                uk_host_resolve(k, roots[j], host, sizeof(host),
                                1) == 0 &&
                access(host, F_OK) == 0)
                found = 1;      /* rootfs 下层在场, 不计 missing */
            if (!found) miss++;
        }
    }
    /* plan/apply 同口径 (phase29): plan 出目标标, 本地逐条
     * 落 sink 并报 verbose; stats 口径与 uk_restorecon_apply
     * 逐项一致 (unmatched/unchanged/changed/applied/failed)。 */
    {
        int32_t *sel_idx = (int32_t *)xmalloc(
            sizeof(int32_t) * (n ? n : 1));
        uint8_t *pat_seen = (uint8_t *)xmalloc(ntab ? ntab : 1);
        uint32_t nseen = 0;
        memset(pat_seen, 0, ntab ? ntab : 1);
        uk_restorecon_plan_idx(tab, ntab, paths, cur, n, out,
                               sel_idx);
        for (i = 0; i < n; i++)
            if (sel_idx[i] >= 0 && !pat_seen[sel_idx[i]]) {
                pat_seen[sel_idx[i]] = 1; nseen++;
            }
        if (pat_total) *pat_total = ntab;
        if (pat_unmatched)
            *pat_unmatched = (n == 0 && ndigest_skipped)
                           ? 0 : ntab - nseen;
        free(sel_idx); free(pat_seen);
    }
    memset(&st, 0, sizeof(st));
    for (i = 0; i < n; i++) {
        char eff[128];
        /* plan 无命中回 cur 原指针; 命中回策略 ctx 串指针,
         * 与 guest_label 缓冲不可能同址, 指针等即 unmatched。
         * phase72: 有效目标按 ctx_mode 分部合并当前上下文。 */
        if (out[i] == cur[i]) { st.unmatched++; continue; }
        if (uk_ctx_merge_restorecon(cur[i], out[i], ctx_mode,
                                    eff, sizeof(eff)) != 0)
            snprintf(eff, sizeof(eff), "%s", out[i]);
        if (cur[i] && !strcmp(eff, cur[i]) && !force) {
            st.unchanged++; continue;
        }
        st.changed++;
        if (verbose) verbose(verbose_ctx, paths[i], cur[i], eff);
        if (dry_run) continue;
        if (uk_restorecon_vfs_sink(k, paths[i], eff) != 0)
            st.sink_failed++;
        else
            st.applied++;
    }
    /* phase72: -D/-I 成功 (无 sink 失败) 后存/更新 root 目录
     * 摘要; dry 不存; root 非目录/不在 memfs 不存不伪造。 */
    if (digest_mode && recursive && mroots && !dry_run &&
        st.sink_failed == 0) {
        for (j = 0; j < nroots; j++) {
            int32_t fi;
            if (root_skip && root_skip[j]) continue;
            fi = uk_file_find(k, mroots[j]);
            if (fi >= 0 &&
                (k->files[fi].mode & 0170000u) == 0040000u) {
                snprintf(k->files[fi].sehash,
                         sizeof(k->files[fi].sehash), "%s",
                         spec_digest);
                /* phase73: sehash 随 meta 落盘重启保留;
                 * meta 写失败不计 stored 响亮登记 */
                if (!uk_persist_active() ||
                    uk_persist_excluded(mroots[j]) ||
                    uk_persist_write_meta(k, &k->files[fi]) == 0)
                    ndigest_stored++;
            }
        }
    }
    if (stats) *stats = st;
    free(tab); free((void *)paths); free((void *)cur);
    free((void *)out); free(mroots); free(mexcl); free(lower_m);
    free(root_skip); free(root_mid);
    if (hard_skipped) *hard_skipped = nhard_skipped;
    if (xdev_skipped) *xdev_skipped = nxdev_skipped;
    if (digest_skipped) *digest_skipped = ndigest_skipped;
    if (digest_stored) *digest_stored = ndigest_stored;
    if (skipped_pats) *skipped_pats = skipped;
    if (missing) *missing = miss;
    if (excluded) *excluded = nexcluded;
    if (copyup_out) *copyup_out = ncopyup;
    if (copyup_skipped_out) *copyup_skipped_out = ncopyup_skipped;
    return 0;
}
static int uk_restorecon_vfs_apply(uk_kernel *k, int dry_run,
                                   uk_restorecon_stats *stats,
                                   uint32_t *skipped_pats) {
    return uk_restorecon_vfs_apply_paths(k, dry_run, stats,
                                         skipped_pats, NULL, 0, 1,
                                         NULL, NULL, 0, 0, NULL,
                                         NULL, NULL, NULL, NULL,
                                         0, 0, NULL, NULL, NULL,
                                         NULL, 0, 0, NULL, NULL);
}

/* 把一个 memfs 条目写穿透到上层。返回 0 成功/无需, 负 errno 失败
 * (失败记 errseq 供 fsync 报告点如实报, 并响亮计数)。
 * force=0 (普通 write 路径): >1MiB 文件节流, 自上次落盘增长
 * 不满 1MiB 时 defer (close/fsync/flush/rename 强制落盘兜底),
 * 避免 apt lists/pkgcache 逐块写触发平方级全量哈希+重写。 */
static int uk_persist_sync_idx2(uk_kernel *k, int32_t fi, int force) {
    uk_file *f;
    uk_persist_track *t;
    uint64_t hash;
    char host[1024];
    uint32_t type;
    if (!uk_persist_active() || fi < 0 || fi >= UK_NFILE) return 0;
    f = &k->files[fi];
    if (!f->used || uk_persist_excluded(f->path) ||
        uk_persist_type_excluded(f->mode) ||
        uk_persist_under_mount(k, f->path))
        return 0; /* phase32: 挂载期内容不落 overlay 上层 */
    type = f->mode & 0170000u;
    t = uk_persist_track_find(f->path);
    if (uk_persist_is_node(f->mode)) {
        /* distro phase74: 特殊节点 meta-only 落盘。公有上层
         * 不造宿主 char/block/FIFO 冒充 (宿主权限/SELinux 面
         * 亦不许), mode/uid/gid/rdev/label 全在 meta, 装载
         * 按 meta 重建节点; 陈旧上层普通条目先清防装载误认
         * 普通文件盖过节点; 同名 whiteout 标记清除 (节点
         * 本体存在与遮蔽互斥, WHITEOUT 改名源处同口径)。 */
        struct stat st;
        if (t && t->mode == f->mode && t->uid == f->uid &&
            t->gid == f->gid && t->rdev == f->rdev &&
            t->mtime_s == f->mtime_s && t->mtime_ns == f->mtime_ns &&
            !strcmp(t->label, uk_persist_guest_label(k, f)) &&
            uk_wh_index(f->path) < 0)
            return 0; /* 未变不重复落盘 */
        if (!uk_persist_host(host, sizeof(host), "upper", f->path, "") &&
            uk_persist_parent_ok(host) && lstat(host, &st) == 0) {
            if (S_ISDIR(st.st_mode)) (void)rmdir(host);
            else unlink(host);
            uk_persist_fsync_dir_of(host);
        }
        if (uk_persist_write_meta(k, f)) goto ioerr;
        if (uk_wh_index(f->path) >= 0) {
            char wh[1024];
            uk_wh_remove(f->path);
            if (!uk_persist_host(wh, sizeof(wh), "whiteout", f->path,
                                 ".ukwh") &&
                uk_persist_parent_ok(wh)) {
                unlink(wh);
                uk_persist_fsync_dir_of(wh);
            }
        }
        if (!t) {
            int i;
            for (i = 0; i < UK_PERSIST_NTRACK; i++)
                if (!uk_persist_tracks[i].used) {
                    t = &uk_persist_tracks[i];
                    break;
                }
            if (!t) return 0; /* 跟踪表满: 已落盘 */
            memset(t, 0, sizeof(*t));
            t->used = 1;
            snprintf(t->path, sizeof(t->path), "%s", f->path);
        }
        if (uk_persist_used >= t->len) uk_persist_used -= t->len;
        t->hash = 0; t->mode = f->mode; t->uid = f->uid;
        t->gid = f->gid; t->rdev = f->rdev; t->len = 0;
        t->mtime_s = f->mtime_s; t->mtime_ns = f->mtime_ns;
        snprintf(t->label, sizeof(t->label), "%s",
                 uk_persist_guest_label(k, f));
        uk_persist_writes++;
        return 0;
    }
    if (!force && type != 0040000u && type != 0120000u &&
        f->len > (1u << 20) && t && f->len >= t->len &&
        f->len - t->len < (1u << 20))
        return 0; /* 大文件节流 defer, 强制点落盘 */
    /* P0 apt phase2: gpgv method 逐行写 apt.data (~2500 次小写),
     * phase1 的 200ms 时间窗在解释器慢+宿主高负载下失效 (逐行
     * 间隔 >200ms 时每次全量哈希+原子重写+fsync+meta, persist
     * 模式 update 卡 gpgv Working)。改字节节流: 普通写自上次
     * 落盘变化不满 1MiB 一律 defer (含新建小文件), 同真 fs
     * 未 fsync 页缓存语义; close/fsync/flush/rename/退出强制
     * 点落盘兜底, 不丢已确认数据。O_SYNC 写由调用方 force。 */
    if (!force && type != 0040000u && type != 0120000u) {
        uint64_t old = t ? t->len : 0;
        uint64_t diff = f->len >= old ? f->len - old : old - f->len;
        if (diff < (1u << 20)) return 0;
    }
    hash = uk_persist_hash(f->data, type == 0040000u ? 0 : f->len);
    if (t && t->hash == hash && t->mode == f->mode && t->uid == f->uid &&
        t->gid == f->gid && t->len == f->len &&
        t->mtime_s == f->mtime_s && t->mtime_ns == f->mtime_ns &&
        !strcmp(t->label, uk_persist_guest_label(k, f)))
        return 0; /* 未变 (含 guest 标签), 不重复落盘 */
    /* 配额: 新增字节超限则拒绝写回 (memfs 内容保留, errseq 报) */
    if (type != 0040000u) {
        uint64_t old = t ? t->len : 0;
        if (f->len > old &&
            uk_persist_used + (f->len - old) > uk_persist_quota()) {
            uk_errseq_set(&f->wb_err, 28); /* ENOSPC */
            uk_persist_errors++;
            fprintf(stderr, "ukernel: persist quota exceeded at %s "
                            "(used=%llu quota=%llu)\n", f->path,
                    (unsigned long long)uk_persist_used,
                    (unsigned long long)uk_persist_quota());
            return -28;
        }
    }
    if (uk_persist_host(host, sizeof(host), "upper", f->path, ""))
        return -36; /* ENAMETOOLONG */
    if (type == 0040000u) { /* 目录 */
        struct stat st;
        if (uk_persist_mkdir_p(host)) goto ioerr;
        if (stat(host, &st) == 0 && !S_ISDIR(st.st_mode)) goto ioerr;
        (void)chmod(host, (mode_t)(f->mode & 07777));
        uk_persist_fsync_dir_of(host);
    } else if (type == 0120000u) { /* 符号链接: 临时链接 + rename 原子替换 */
        char tmp[800], tgt[UK_FILESZ];
        uint32_t tl = f->len < sizeof(tgt) - 1 ? f->len : sizeof(tgt) - 1;
        memcpy(tgt, f->data, tl); tgt[tl] = 0;
        if (uk_persist_parent_p(host)) goto ioerr;
        snprintf(tmp, sizeof(tmp), "%s.uktmp-%ld-%u", host,
                 (long)getpid(), ++uk_persist_tmp_ctr);
        unlink(tmp);
        if (symlink(tgt, tmp) || rename(tmp, host)) {
            unlink(tmp);
            goto ioerr;
        }
        uk_persist_fsync_dir_of(host);
    } else { /* 普通文件 (含无类型位旧条目) */
        struct stat st;
        if (!uk_persist_parent_ok(host)) goto ioerr; /* 防逃逸 */
        if (lstat(host, &st) == 0 && S_ISDIR(st.st_mode)) {
            /* 上层是目录而 guest 变文件: 空目录先移除再写 */
            if (rmdir(host)) goto ioerr;
        }
        if (uk_persist_write_atomic(host, f->data, f->len,
                                    f->mode & 07777 ? f->mode : 0644))
            goto ioerr;
    }
    if (uk_persist_write_meta(k, f)) goto ioerr;
    /* 上层条目存在即清除同名 whiteout (文件与标记互斥) */
    if (uk_wh_index(f->path) >= 0) {
        char wh[1024];
        uk_wh_remove(f->path);
        if (!uk_persist_host(wh, sizeof(wh), "whiteout", f->path,
                             ".ukwh") &&
            uk_persist_parent_ok(wh)) {
            unlink(wh);
            uk_persist_fsync_dir_of(wh);
        }
    }
    if (!t) {
        int i;
        for (i = 0; i < UK_PERSIST_NTRACK; i++)
            if (!uk_persist_tracks[i].used) {
                t = &uk_persist_tracks[i];
                break;
            }
        if (!t) return 0; /* 跟踪表满: 已落盘, 只是下次重写 */
        memset(t, 0, sizeof(*t));
        t->used = 1;
        snprintf(t->path, sizeof(t->path), "%s", f->path);
        t->len = 0;
    }
    if (uk_persist_used >= t->len) uk_persist_used -= t->len;
    uk_persist_used += f->len;
    t->hash = hash; t->mode = f->mode; t->uid = f->uid; t->gid = f->gid;
    t->rdev = f->rdev;
    { struct timespec ts_; clock_gettime(CLOCK_MONOTONIC, &ts_);
      t->last_ms = (int64_t)ts_.tv_sec * 1000 + ts_.tv_nsec / 1000000; }
    t->len = f->len; t->mtime_s = f->mtime_s; t->mtime_ns = f->mtime_ns;
    snprintf(t->label, sizeof(t->label), "%s",
             uk_persist_guest_label(k, f));
    uk_persist_writes++;
    return 0;
ioerr:
    uk_errseq_set(&f->wb_err, 5); /* EIO */
    uk_persist_errors++;
    fprintf(stderr, "ukernel: persist write-back failed at %s: %s\n",
            f->path, strerror(errno));
    return -5;
}

static int uk_persist_sync_idx(uk_kernel *k, int32_t fi) {
    return uk_persist_sync_idx2(k, fi, 0);
}
static int uk_persist_sync_force(uk_kernel *k, int32_t fi) {
    return uk_persist_sync_idx2(k, fi, 1);
}

/* 删除上层条目; 下层存在时立 whiteout (persist 关闭时仅会话表) */
static void uk_persist_delete(uk_kernel *k, const char *mpath) {
    int lower;
    if (uk_persist_excluded(mpath)) return;
    lower = uk_persist_lower_exists(k, mpath);
    if (uk_persist_under_mount(k, mpath)) {
        /* phase32: 挂载期内删除只立会话 whiteout 遮蔽 bind 源,
         * 不删 overlay 上层/不落持久 whiteout; umount 时清
         * 挂载期 whiteout 恢复下层。 */
        if (lower) uk_wh_add(k, mpath);
        else uk_wh_remove(mpath);
        return;
    }
    if (uk_persist_active()) {
        char host[1024];
        struct stat st;
        /* 父链符号链接不跟随: 删除不得删到上层之外 (防逃逸) */
        if (!uk_persist_host(host, sizeof(host), "upper", mpath, "") &&
            uk_persist_parent_ok(host)) {
            if (lstat(host, &st) == 0) {
                if (S_ISDIR(st.st_mode)) (void)rmdir(host);
                else unlink(host);
                uk_persist_fsync_dir_of(host);
            }
        }
        if (!uk_persist_host(host, sizeof(host), "meta", mpath,
                             ".ukmeta") &&
            uk_persist_parent_ok(host)) {
            unlink(host);
            uk_persist_fsync_dir_of(host);
        }
        if (lower) {
            char wh[1024];
            if (!uk_persist_host(wh, sizeof(wh), "whiteout", mpath,
                                 ".ukwh") &&
                uk_persist_write_atomic(wh, (const uint8_t *)"", 0, 0600)) {
                uk_persist_errors++;
                fprintf(stderr, "ukernel: persist whiteout failed at "
                                "%s\n", mpath);
            }
        }
    }
    if (lower) uk_wh_add(k, mpath);
    else uk_wh_remove(mpath);
    uk_persist_track_drop(mpath);
}

static int uk_persist_rm_rf(const char *path); /* 定义见工厂重置 */
/* distro phase37: meta/whiteout 宿主子树随目录 rename 整树迁移。
 * 旧口径只迁条目自身 .ukmeta/.ukwh, 子项标记挂旧前缀;
 * 跟踪表路径已改名且内容未变, flush 哈希跳过不重写新 meta,
 * 重启后子项 uid/gid/mtime/label/sehash 全丢默认, 子项
 * whiteout 不随迁则删除子项重启复活/旧名重建误遮。
 * 目标下旧子树 (被替换空目录残留) 先清不带入新树。 */
static void uk_persist_migrate_tree(const char *tree,
                                    const char *old_mpath,
                                    const char *new_mpath) {
    char oh[1024], nh[1024];
    struct stat st;
    if (uk_persist_host(oh, sizeof(oh), tree, old_mpath, "") ||
        uk_persist_host(nh, sizeof(nh), tree, new_mpath, ""))
        return;
    if (!strcmp(oh, nh)) return;
    /* 父链符号链接不跟随: 整树清除/迁移不得作用到上层之外 */
    if (!uk_persist_parent_ok(oh) || !uk_persist_parent_ok(nh)) {
        uk_persist_errors++;
        fprintf(stderr, "ukernel: persist %s migrate %s -> %s "
                        "refused: symlinked parent (loud)\n",
                tree, old_mpath, new_mpath);
        return;
    }
    if (lstat(nh, &st) == 0 && uk_persist_rm_rf(nh)) {
        uk_persist_errors++;
        fprintf(stderr, "ukernel: persist %s stale tree clear %s "
                        "failed: %s\n", tree, new_mpath,
                strerror(errno));
    }
    if (lstat(oh, &st) == 0 && S_ISDIR(st.st_mode)) {
        if (uk_persist_parent_p(nh) || rename(oh, nh)) {
            uk_persist_errors++;
            fprintf(stderr, "ukernel: persist %s tree rename %s -> %s "
                            "failed: %s\n", tree, old_mpath, new_mpath,
                    strerror(errno));
        } else {
            uk_persist_fsync_dir_of(oh);
            uk_persist_fsync_dir_of(nh);
        }
    }
}

/* distro phase38: rename 后整棵新子树 guest 标签按新路径
 * filecon 重推导 (phase20 口径扩到子项; 旧口径只有被
 * rename 条目自身重推导, 子项 meta 随迁仍带旧标冒充)。
 * sync=1 时逐项写穿透 meta (跟踪表 label 不符触发落盘)。 */
static void uk_persist_relabel_tree(uk_kernel *k, const char *new_mpath,
                                    int sync) {
    size_t nl = strlen(new_mpath);
    uint32_t i;
    /* apt phase2: rename 普通文件 (dpkg .dpkg-new 逐文件) 时
     * 子树即自身, 免扫 8192 槽; 目录/无条目仍整树扫描。 */
    { int32_t fi = uk_file_find(k, new_mpath);
      if (fi >= 0 && (k->files[fi].mode & 0170000u) != 0040000u) {
          k->files[fi].guest_label[0] = 0;
          (void)uk_persist_guest_label(k, &k->files[fi]);
          if (sync) (void)uk_persist_sync_force(k, fi);
          return;
      } }
    for (i = 0; i < UK_NFILE; i++) {
        const char *p;
        if (!k->files[i].used) continue;
        p = k->files[i].path;
        if (strcmp(p, new_mpath) &&
            !(nl == 1 && new_mpath[0] == '/' && p[0] == '/' && p[1]) &&
            !(!strncmp(p, new_mpath, nl) && p[nl] == '/'))
            continue;
        k->files[i].guest_label[0] = 0;
        (void)uk_persist_guest_label(k, &k->files[i]);
        if (sync) (void)uk_persist_sync_force(k, (int32_t)i);
    }
}

/* rename 落上层: 上层旧条目宿主 rename 原子迁移 (含 meta);
 * 上层无旧条目 (下层 copy-up 形) 则把新条目写穿透;
 * 旧名下层存在立 whiteout, 新名 whiteout 清除。 */
static void uk_persist_rename(uk_kernel *k, const char *old_mpath,
                              const char *new_mpath) {
    int32_t fi;
    if (!uk_persist_active() || uk_persist_excluded(new_mpath) ||
        uk_persist_under_mount(k, old_mpath) ||
        uk_persist_under_mount(k, new_mpath)) {
        /* persist 关闭/挂载期内: 会话 whiteout 仍维护遮蔽语义,
         * 不迁移 overlay 上层 (phase32) */
        if (uk_persist_lower_exists(k, old_mpath)) uk_wh_add(k, old_mpath);
        uk_wh_remove(new_mpath);
        /* phase20/38: 会话内整棵新子树同样重推导标签 */
        uk_persist_relabel_tree(k, new_mpath, 0);
        return;
    }
    {
        char oh[1024], nh[1024], om[1024], nm[1024];
        struct stat st;
        int have_upper = 0;
        if (!uk_persist_host(oh, sizeof(oh), "upper", old_mpath, "") &&
            !uk_persist_host(nh, sizeof(nh), "upper", new_mpath, "") &&
            lstat(oh, &st) == 0)
            have_upper = 1;
        /* 大文件节流 defer 的内容先强制落盘到新名 (write_atomic),
         * 再清旧上层; 否则宿主 rename 会把旧内容盖回新名。 */
        fi = uk_file_find(k, new_mpath);
        if (fi >= 0 && uk_persist_sync_idx(k, fi) == 0 && have_upper) { /* apt phase2 rename 可 defer, flush/exit 落盘 */
            char om2[1024];
            if (uk_persist_parent_ok(oh)) unlink(oh);
            if (!uk_persist_host(om2, sizeof(om2), "meta", old_mpath,
                                 ".ukmeta") &&
                uk_persist_parent_ok(om2))
                unlink(om2);
            uk_persist_track_drop(old_mpath);
            uk_persist_fsync_dir_of(oh);
            have_upper = 0;
        }
        if (have_upper) {
            if (uk_persist_parent_p(nh) || rename(oh, nh)) {
                uk_persist_errors++;
                fprintf(stderr, "ukernel: persist rename %s -> %s "
                                "failed: %s\n", old_mpath, new_mpath,
                        strerror(errno));
            } else {
                uk_persist_fsync_dir_of(oh);
                uk_persist_fsync_dir_of(nh);
                if (!uk_persist_host(om, sizeof(om), "meta", old_mpath,
                                     ".ukmeta") &&
                    !uk_persist_host(nm, sizeof(nm), "meta", new_mpath,
                                     ".ukmeta") &&
                    lstat(om, &st) == 0) {
                    (void)uk_persist_parent_p(nm);
                    (void)rename(om, nm);
                    uk_persist_fsync_dir_of(nm);
                }
                /* 跟踪表改名, 内容哈希不变 */
                {
                    uk_persist_track *t =
                        uk_persist_track_find(old_mpath);
                    uk_persist_track_drop(new_mpath);
                    if (t)
                        snprintf(t->path, sizeof(t->path), "%.127s",
                                 new_mpath);
                }
            }
        } else {
            fi = uk_file_find(k, new_mpath);
            if (fi >= 0) (void)uk_persist_sync_idx(k, fi);
            /* phase74: meta-only 节点无 upper 本体, 旧 meta
             * 不清则装载按旧名复活节点; 新 meta 已由 sync
             * 写就, 旧 meta+旧跟踪一并清。 */
            if (strcmp(old_mpath, new_mpath)) {
                char om2[1024];
                if (!uk_persist_host(om2, sizeof(om2), "meta",
                                     old_mpath, ".ukmeta") &&
                    uk_persist_parent_ok(om2)) {
                    unlink(om2);
                    uk_persist_fsync_dir_of(om2);
                }
                uk_persist_track_drop(old_mpath);
            }
        }
    }
    /* phase37: 子项 meta/whiteout 宿主子树随迁 (目录 rename) */
    uk_persist_migrate_tree("meta", old_mpath, new_mpath);
    uk_persist_migrate_tree("whiteout", old_mpath, new_mpath);
    /* 旧名遮蔽/新名清除 (delete 逻辑的 whiteout 半边) */
    if (uk_persist_lower_exists(k, old_mpath)) {
        char wh[1024];
        uk_wh_add(k, old_mpath);
        if (!uk_persist_host(wh, sizeof(wh), "whiteout", old_mpath,
                             ".ukwh"))
            (void)uk_persist_write_atomic(wh, (const uint8_t *)"", 0,
                                          0600);
    }
    if (uk_wh_index(new_mpath) >= 0) {
        char wh[1024];
        uk_wh_remove(new_mpath);
        if (!uk_persist_host(wh, sizeof(wh), "whiteout", new_mpath,
                             ".ukwh")) {
            unlink(wh);
            uk_persist_fsync_dir_of(wh);
        }
    }
    /* phase20/38 策略线: rename 后整棵新子树 guest 标签按新
     * 路径 filecon 重推导并写穿透 meta (跨目录移动不带旧
     * 标签冒充, 子项同口径); guest 策略 absent 时清标如实
     * 登记 "-"。 */
    uk_persist_relabel_tree(k, new_mpath, 0); /* apt phase2: 标签重推导不逐文件 force */
}

/* distro phase75: renameat2 EXCHANGE 持久整树同步。旧面只
 * sync 两根 + relabel(sync=0): 下层子项 copy-up 后整树互换,
 * 旧路径下层子项无 whiteout 会话内复活可达 (实测 /a/x 交换
 * 后仍可 open), 子项上层/meta/whiteout/跟踪挂旧前缀靠退出
 * flush 兜底, 崩溃即错位。现: 会话 whiteout 与跟踪表整树
 * 互换、whiteout 宿主子树三趟互换、上层+下层子树中 memfs
 * 已消失路径逐项 delete (删上层/meta、下层存在立 whiteout)、
 * 两棵新树整树 relabel+sync 写穿透。rootfs 公有目录完整
 * 读/写/删口径, 不靠退出 flush 冒充当场落盘。 */
static void uk_persist_exchange_collect(char (**list)[UK_PATH_CAP],
                                        uint32_t *n, uint32_t *cap,
                                        const char *mpath) {
    uint32_t i;
    for (i = 0; i < *n; i++)
        if (!strcmp((*list)[i], mpath)) return;
    if (*n == *cap) {
        *cap = *cap ? *cap * 2 : 64;
        *list = (char (*)[UK_PATH_CAP])xrealloc(
            *list, sizeof(**list) * *cap);
    }
    snprintf((*list)[(*n)++], UK_PATH_CAP, "%s", mpath);
}
static void uk_persist_exchange_walk(char (**list)[UK_PATH_CAP],
                                     uint32_t *n, uint32_t *cap,
                                     const char *host_root,
                                     const char *mpath_root) {
    uint32_t scap = 64, sp = 0, visited = 0;
    char (*shost)[1024] =
        (char (*)[1024])xmalloc(sizeof(*shost) * scap);
    char (*smp)[UK_PATH_CAP] =
        (char (*)[UK_PATH_CAP])xmalloc(sizeof(*smp) * scap);
    snprintf(shost[sp], 1024, "%s", host_root);
    snprintf(smp[sp], UK_PATH_CAP, "%s", mpath_root);
    sp++;
    while (sp) {
        char host[1024], mp[UK_PATH_CAP];
        struct stat lst;
        DIR *d;
        struct dirent *de;
        sp--;
        snprintf(host, sizeof(host), "%s", shost[sp]);
        snprintf(mp, sizeof(mp), "%s", smp[sp]);
        if (++visited > (1u << 20)) break;
        if (lstat(host, &lst) != 0 || !S_ISDIR(lst.st_mode)) continue;
        d = opendir(host);
        if (!d) continue;
        while ((de = readdir(d)) != NULL) {
            char ch[1024], cm[UK_PATH_CAP];
            struct stat cst;
            if (!strcmp(de->d_name, ".") || !strcmp(de->d_name, ".."))
                continue;
            { char gn[256];
              if (uk_host_public(host))
                  uk_name_decode_comp(de->d_name, gn, sizeof(gn));
              else snprintf(gn, sizeof(gn), "%s", de->d_name);
              if (snprintf(ch, sizeof(ch), "%s/%s", host,
                           de->d_name) >= (int)sizeof(ch) ||
                  snprintf(cm, sizeof(cm), "%s/%s", mp,
                           gn) >= (int)sizeof(cm))
                  continue; }
            uk_persist_exchange_collect(list, n, cap, cm);
            if (lstat(ch, &cst) == 0 && S_ISDIR(cst.st_mode)) {
                if (sp == scap) {
                    scap *= 2;
                    shost = (char (*)[1024])xrealloc(
                        shost, sizeof(*shost) * scap);
                    smp = (char (*)[UK_PATH_CAP])xrealloc(
                        smp, sizeof(*smp) * scap);
                }
                snprintf(shost[sp], 1024, "%s", ch);
                snprintf(smp[sp], UK_PATH_CAP, "%s", cm);
                sp++;
            }
        }
        closedir(d);
    }
    free(shost);
    free(smp);
}
static int uk_persist_path_under(const char *path, const char *prefix) {
    size_t l = strlen(prefix);
    if (l == 1 && prefix[0] == '/') return path[0] == '/' && path[1];
    return !strncmp(path, prefix, l) && path[l] == '/';
}
static void uk_persist_exchange(uk_kernel *k, const char *guest_o,
                                const char *mo, const char *guest_n,
                                const char *mn, const char *tmp) {
    char (*list)[UK_PATH_CAP] = NULL;
    uint32_t n = 0, cap = 0, i;
    int j, pass;
    int host_side = uk_persist_active() &&
                    !uk_persist_under_mount(k, mo) &&
                    !uk_persist_under_mount(k, mn);
    /* 会话 whiteout 整树互换 (根存在清根标记) */
    for (pass = 0; pass < 3; pass++) {
        const char *from = pass == 0 ? mo : pass == 1 ? mn : tmp;
        const char *to = pass == 0 ? tmp : pass == 1 ? mo : mn;
        size_t fl = strlen(from);
        for (j = 0; j < uk_wh_n; j++)
            if (uk_persist_path_under(uk_wh_paths[j], from)) {
                char np[UK_PATH_CAP];
                snprintf(np, sizeof(np), "%s%s", to,
                         uk_wh_paths[j] + fl);
                snprintf(uk_wh_paths[j], UK_PERSIST_MAXPATH, "%s", np);
            }
    }
    uk_wh_remove(mo);
    uk_wh_remove(mn);
    /* 跟踪表整树互换 (含根, 哈希随条目走防误跳过/误删) */
    for (pass = 0; pass < 3; pass++) {
        const char *from = pass == 0 ? mo : pass == 1 ? mn : tmp;
        const char *to = pass == 0 ? tmp : pass == 1 ? mo : mn;
        size_t fl = strlen(from);
        for (j = 0; j < UK_PERSIST_NTRACK; j++)
            if (uk_persist_tracks[j].used &&
                (!strcmp(uk_persist_tracks[j].path, from) ||
                 uk_persist_path_under(uk_persist_tracks[j].path,
                                       from))) {
                char np[UK_PATH_CAP];
                snprintf(np, sizeof(np), "%s%s", to,
                         uk_persist_tracks[j].path + fl);
                snprintf(uk_persist_tracks[j].path,
                         sizeof(uk_persist_tracks[j].path), "%s", np);
            }
    }
    if (host_side) {
        char host[1024];
        /* whiteout 宿主子树三趟互换 + 根标记清除 */
        uk_persist_migrate_tree("whiteout", mo, tmp);
        uk_persist_migrate_tree("whiteout", mn, mo);
        uk_persist_migrate_tree("whiteout", tmp, mn);
        if (!uk_persist_host(host, sizeof(host), "whiteout", mo,
                             ".ukwh") &&
            uk_persist_parent_ok(host))
            unlink(host);
        if (!uk_persist_host(host, sizeof(host), "whiteout", mn,
                             ".ukwh") &&
            uk_persist_parent_ok(host))
            unlink(host);
        /* 上层子树陈旧路径收集 */
        if (!uk_persist_host(host, sizeof(host), "upper", mo, ""))
            uk_persist_exchange_walk(&list, &n, &cap, host, mo);
        if (!uk_persist_host(host, sizeof(host), "upper", mn, ""))
            uk_persist_exchange_walk(&list, &n, &cap, host, mn);
    }
    /* 下层子树路径收集 (旧名子项消失须立 whiteout) */
    { char host[1024];
      if (uk_host_resolve(k, guest_o, host, sizeof(host), 0) == 0)
          uk_persist_exchange_walk(&list, &n, &cap, host, mo);
      if (uk_host_resolve(k, guest_n, host, sizeof(host), 0) == 0)
          uk_persist_exchange_walk(&list, &n, &cap, host, mn); }
    /* 深路径先删 (目录 rmdir 须空), memfs 已消失者逐项 delete */
    for (i = 1; i < n; i++) {
        char key[UK_PATH_CAP];
        uint32_t m = i;
        snprintf(key, sizeof(key), "%s", list[i]);
        while (m > 0 && strlen(list[m - 1]) < strlen(key)) {
            snprintf(list[m], UK_PATH_CAP, "%s", list[m - 1]);
            m--;
        }
        snprintf(list[m], UK_PATH_CAP, "%s", key);
    }
    for (i = 0; i < n; i++)
        if (uk_file_find(k, list[i]) < 0)
            uk_persist_delete(k, list[i]);
    free(list);
    /* 现存条目同名 whiteout 清除 (含祖先 delete 误立面) */
    for (i = 0; i < UK_NFILE; i++)
        if (k->files[i].used &&
            (!strcmp(k->files[i].path, mo) ||
             !strcmp(k->files[i].path, mn) ||
             uk_persist_path_under(k->files[i].path, mo) ||
             uk_persist_path_under(k->files[i].path, mn)) &&
            uk_wh_index(k->files[i].path) >= 0) {
            char wh[1024];
            uk_wh_remove(k->files[i].path);
            if (host_side &&
                !uk_persist_host(wh, sizeof(wh), "whiteout",
                                 k->files[i].path, ".ukwh") &&
                uk_persist_parent_ok(wh)) {
                unlink(wh);
                uk_persist_fsync_dir_of(wh);
            }
        }
    /* 两棵新树整树标签重推导 + 写穿透 */
    uk_persist_relabel_tree(k, mo, 1);
    uk_persist_relabel_tree(k, mn, 1);
}

/* 全量 flush: 全部 memfs 条目写穿透 (哈希跳过未变) + 跟踪表里
 * 已消失条目删除/立 whiteout + fsync 上层根。fsync/sync/close/
 * exit 安全网共用, 捕获任何未挂钩的变更路径。 */
static void uk_persist_flush(uk_kernel *k) {
    uint32_t i;
    int j;
    if (!uk_persist_active() || !uk_persist_loaded) return;
    for (i = 0; i < UK_NFILE; i++)
        if (k->files[i].used) (void)uk_persist_sync_force(k, (int32_t)i);
    for (j = 0; j < UK_PERSIST_NTRACK; j++) {
        char path[UK_PERSIST_MAXPATH];
        if (!uk_persist_tracks[j].used) continue;
        snprintf(path, sizeof(path), "%s", uk_persist_tracks[j].path);
        /* phase32: 挂载下跟踪项被 shadow 隐藏改名, 非真删除 */
        if (!uk_persist_under_mount(k, path) &&
            uk_file_find(k, path) < 0)
            uk_persist_delete(k, path);
    }
    {
        char root[1024];
        int fd;
        snprintf(root, sizeof(root), "%s/upper", uk_persist_dir);
        fd = open(root, O_RDONLY);
        if (fd >= 0) { (void)fsync(fd); close(fd); }
    }
}

/* ---- 上层装入 (重启保留) ---- */
static void uk_persist_read_meta(const char *mpath, uk_file *f) {
    char host[1024], text[512];
    FILE *fp;
    unsigned mode = 0, uid = 0, gid = 0;
    long long ms = 0, mns = 0;
    if (uk_persist_host(host, sizeof(host), "meta", mpath, ".ukmeta"))
        return;
    fp = fopen(host, "r");
    if (!fp) return; /* 元数据缺失给默认并响亮计数 (batch-080 §2.1) */
    if (fgets(text, sizeof(text), fp) &&
        sscanf(text, "mode=%o uid=%u gid=%u mtime=%lld.%lld",
               &mode, &uid, &gid, &ms, &mns) >= 3) {
        if (mode) f->mode = mode;
        f->uid = uid; f->gid = gid;
        if (ms) { f->mtime_s = ms; f->mtime_ns = mns; }
        { const char *lp = strstr(text, " label=");
          if (lp) { /* phase20: guest 标签读回 (旧 meta 无 label 给空,
                      * 装入后按 filecon 推导, 不伪造) */
              size_t ln = strcspn(lp + 7, " \t\r\n");
              if (ln && ln < sizeof(f->guest_label) &&
                  strncmp(lp + 7, "-", ln)) {
                  memcpy(f->guest_label, lp + 7, ln);
                  f->guest_label[ln] = 0;
              }
          }
          { const char *rp = strstr(text, " rdev=");
            if (rp) /* phase74: 节点 dev_t 读回 (旧 meta 无给 0) */
                f->rdev = (uint32_t)strtoul(rp + 6, NULL, 10); }
          { const char *sp = strstr(text, " sehash=");
            if (sp) { /* phase73: 摘要读回 (64 hex 才收, 畸形丢弃) */
                size_t ln = strcspn(sp + 8, " \t\r\n");
                if (ln == 64) {
                    memcpy(f->sehash, sp + 8, 64);
                    f->sehash[64] = 0;
                }
            } } }
    }
    fclose(fp);
}

static void uk_persist_load_walk(uk_kernel *k, const char *hostdir,
                                 const char *mprefix) {
    DIR *d = opendir(hostdir);
    struct dirent *de;
    if (!d) return;
    while ((de = readdir(d)) != NULL) {
        char host[1024], mpath[UK_PERSIST_MAXPATH];
        struct stat st;
        int32_t fi;
        if (!strcmp(de->d_name, ".") || !strcmp(de->d_name, ".."))
            continue;
        if (strstr(de->d_name, ".uktmp-")) {
            /* 崩溃残留临时文件: 清理并计数, 不装入 guest 视图 */
            snprintf(host, sizeof(host), "%s/%s", hostdir, de->d_name);
            unlink(host);
            uk_persist_skipped++;
            continue;
        }
        { char gn[256];
          if (uk_host_public(hostdir))
              uk_name_decode_comp(de->d_name, gn, sizeof(gn));
          else snprintf(gn, sizeof(gn), "%s", de->d_name);
          if (snprintf(mpath, sizeof(mpath), "%s/%s", mprefix,
                       gn) >= (int)sizeof(mpath) ||
              snprintf(host, sizeof(host), "%s/%s", hostdir,
                       de->d_name) >= (int)sizeof(host)) {
            uk_persist_skipped++;
            continue;
          } }
        if (lstat(host, &st)) continue;
        if (uk_file_find(k, mpath) >= 0) {
            if (S_ISDIR(st.st_mode))
                uk_persist_load_walk(k, host, mpath);
            continue;
        }
        fi = uk_file_new(k, mpath,
                         k->pol ? uk_label_for_path(k->pol, mpath) : 0);
        if (fi < 0) {
            uk_persist_skipped++;
            fprintf(stderr, "ukernel: persist load: memfs full, "
                            "%s skipped (loud)\n", mpath);
            if (S_ISDIR(st.st_mode))
                uk_persist_load_walk(k, host, mpath);
            continue;
        }
        if (S_ISDIR(st.st_mode)) {
            k->files[fi].mode = 0040000u | (uint32_t)(st.st_mode & 07777);
            uk_persist_read_meta(mpath, &k->files[fi]);
            uk_persist_load_walk(k, host, mpath);
        } else if (S_ISLNK(st.st_mode)) {
            char tgt[UK_FILESZ];
            ssize_t tn = readlink(host, tgt, sizeof(tgt) - 1);
            if (tn < 0) { k->files[fi].used = 0; continue; }
            tgt[tn] = 0;
            { char san[UK_PATH_CAP];
              uk_sanitize_guest_path(k, tgt, san, sizeof(san));
              snprintf(tgt, sizeof(tgt), "%s", san);
              tn = (ssize_t)strlen(tgt); }
            k->files[fi].mode = 0120777u;
            memcpy(k->files[fi].data, tgt, (size_t)tn);
            k->files[fi].len = (uint32_t)tn;
            uk_persist_read_meta(mpath, &k->files[fi]);
            k->files[fi].mode = 0120777u; /* 链接类型位不被 meta 覆盖 */
        } else if (S_ISREG(st.st_mode)) {
            FILE *fp;
            if (st.st_size > (off_t)UK_FILE_MAX ||
                uk_file_ensure(&k->files[fi], (uint32_t)st.st_size)) {
                /* 超 memfs 上限: 跳过并响亮计数, 不截断冒充完整 */
                k->files[fi].used = 0;
                uk_persist_skipped++;
                fprintf(stderr, "ukernel: persist load: %s is %lld "
                                "bytes > UK_FILE_MAX %u, skipped "
                                "(loud)\n", mpath,
                        (long long)st.st_size, UK_FILE_MAX);
                continue;
            }
            fp = fopen(host, "rb");
            if (!fp) { k->files[fi].used = 0; continue; }
            k->files[fi].len = (uint32_t)fread(k->files[fi].data, 1,
                                               (size_t)st.st_size, fp);
            fclose(fp);
            k->files[fi].mode = 0100000u | (uint32_t)(st.st_mode & 07777);
            uk_persist_read_meta(mpath, &k->files[fi]);
            if (!(k->files[fi].mode & 0170000u))
                k->files[fi].mode |= 0100000u;
        } else {
            k->files[fi].used = 0;
            uk_persist_skipped++;
            continue;
        }
        /* 登记跟踪表: 装入内容即已落盘状态, flush 不重复写 */
        {
            uk_persist_track *t = NULL;
            int i;
            for (i = 0; i < UK_PERSIST_NTRACK; i++)
                if (!uk_persist_tracks[i].used) {
                    t = &uk_persist_tracks[i];
                    break;
                }
            if (t) {
                memset(t, 0, sizeof(*t));
                t->used = 1;
                snprintf(t->path, sizeof(t->path), "%s", mpath);
                t->hash = uk_persist_hash(
                    k->files[fi].data,
                    (k->files[fi].mode & 0170000u) == 0040000u
                        ? 0 : k->files[fi].len);
                t->mode = k->files[fi].mode;
                t->uid = k->files[fi].uid;
                t->gid = k->files[fi].gid;
                t->len = k->files[fi].len;
                t->mtime_s = k->files[fi].mtime_s;
                t->mtime_ns = k->files[fi].mtime_ns;
                uk_persist_used += t->len;
            }
        }
    }
    closedir(d);
}

/* distro phase74: meta-only 特殊节点装载。upper 无本体条目,
 * meta mode 类型位为 char/block/FIFO 才重建; 普通文件/目录/
 * 链接的陈旧 meta (upper 已删) 不复活; whiteout 遮蔽面删除
 * 胜出不重建; 已有条目 (upper 装入) 不覆盖。 */
static void uk_persist_load_nodes(uk_kernel *k, const char *hostdir,
                                  const char *mprefix) {
    DIR *d = opendir(hostdir);
    struct dirent *de;
    if (!d) return;
    while ((de = readdir(d)) != NULL) {
        char host[1024], mpath[UK_PERSIST_MAXPATH];
        struct stat st;
        size_t nl;
        int32_t fi;
        if (!strcmp(de->d_name, ".") || !strcmp(de->d_name, ".."))
            continue;
        if (snprintf(host, sizeof(host), "%s/%s", hostdir,
                     de->d_name) >= (int)sizeof(host))
            continue;
        if (lstat(host, &st)) continue;
        if (S_ISDIR(st.st_mode)) {
            char gn[256];
            if (uk_host_public(hostdir))
                uk_name_decode_comp(de->d_name, gn, sizeof(gn));
            else snprintf(gn, sizeof(gn), "%s", de->d_name);
            if (snprintf(mpath, sizeof(mpath), "%s/%s", mprefix,
                         gn) < (int)sizeof(mpath))
                uk_persist_load_nodes(k, host, mpath);
            continue;
        }
        nl = strlen(de->d_name);
        if (nl <= 7 || strcmp(de->d_name + nl - 7, ".ukmeta")) continue;
        { char raw[256], gn[256];
          snprintf(raw, sizeof(raw), "%.*s", (int)(nl - 7),
                   de->d_name);
          if (uk_host_public(hostdir))
              uk_name_decode_comp(raw, gn, sizeof(gn));
          else snprintf(gn, sizeof(gn), "%s", raw);
          if (snprintf(mpath, sizeof(mpath), "%s/%s", mprefix,
                       gn) >= (int)sizeof(mpath))
              continue; }
        if (uk_file_find(k, mpath) >= 0 ||
            uk_persist_excluded(mpath) ||
            uk_persist_whiteouted(k, mpath))
            continue;
        fi = uk_file_new(k, mpath,
                         k->pol ? uk_label_for_path(k->pol, mpath) : 0);
        if (fi < 0) { uk_persist_skipped++; continue; }
        uk_persist_read_meta(mpath, &k->files[fi]);
        if (!uk_persist_is_node(k->files[fi].mode)) {
            k->files[fi].used = 0; /* 非节点陈旧 meta 不复活 */
            continue;
        }
        k->files[fi].len = 0;
        { uk_persist_track *t = NULL; int i;
          for (i = 0; i < UK_PERSIST_NTRACK; i++)
              if (!uk_persist_tracks[i].used) {
                  t = &uk_persist_tracks[i]; break;
              }
          if (t) {
              memset(t, 0, sizeof(*t));
              t->used = 1;
              snprintf(t->path, sizeof(t->path), "%s", mpath);
              t->mode = k->files[fi].mode;
              t->uid = k->files[fi].uid;
              t->gid = k->files[fi].gid;
              t->rdev = k->files[fi].rdev;
              t->mtime_s = k->files[fi].mtime_s;
              t->mtime_ns = k->files[fi].mtime_ns;
              snprintf(t->label, sizeof(t->label), "%s",
                       uk_persist_guest_label(k, &k->files[fi]));
          } }
    }
    closedir(d);
}

static void uk_persist_load_whiteouts(const char *hostdir,
                                      const char *mprefix) {
    DIR *d = opendir(hostdir);
    struct dirent *de;
    if (!d) return;
    while ((de = readdir(d)) != NULL) {
        char host[1024], mpath[UK_PERSIST_MAXPATH];
        struct stat st;
        size_t nl;
        if (!strcmp(de->d_name, ".") || !strcmp(de->d_name, ".."))
            continue;
        if (snprintf(host, sizeof(host), "%s/%s", hostdir,
                     de->d_name) >= (int)sizeof(host))
            continue;
        if (lstat(host, &st)) continue;
        if (S_ISDIR(st.st_mode)) {
            char sub[UK_PERSIST_MAXPATH], gn[256];
            if (uk_host_public(hostdir))
                uk_name_decode_comp(de->d_name, gn, sizeof(gn));
            else snprintf(gn, sizeof(gn), "%s", de->d_name);
            if (snprintf(sub, sizeof(sub), "%s/%s", mprefix,
                         gn) < (int)sizeof(sub))
                uk_persist_load_whiteouts(host, sub);
            continue;
        }
        nl = strlen(de->d_name);
        if (nl <= 5 || strcmp(de->d_name + nl - 5, ".ukwh")) continue;
        { char raw[256], gn[256];
          snprintf(raw, sizeof(raw), "%.*s", (int)(nl - 5),
                   de->d_name);
          if (uk_host_public(hostdir))
              uk_name_decode_comp(raw, gn, sizeof(gn));
          else snprintf(gn, sizeof(gn), "%s", raw);
          if (snprintf(mpath, sizeof(mpath), "%s/%s", mprefix,
                       gn) >= (int)sizeof(mpath))
              continue; }
        uk_wh_add(NULL, mpath); /* 装入面无当前 ns, 下层盖章 */
    }
    closedir(d);
}

/* 指定持久目录 (CLI --persist-dir / JNI 宿主面): 建三棵子树+标记。
 * 返回 0 成功, -1 失败 (调用方响亮报错, 不静默降级为易失)。 */
static int uk_persist_set_dir(const char *dir) {
    char sub[1024];
    const char *trees[3] = { "upper", "whiteout", "meta" };
    int i;
    if (!dir || !*dir || strlen(dir) >= sizeof(uk_persist_dir))
        return -1;
    snprintf(uk_persist_dir, sizeof(uk_persist_dir), "%s", dir);
    /* 去尾斜杠 (根 "/" 除外) 使拼装统一 */
    {
        size_t len = strlen(uk_persist_dir);
        while (len > 1 && uk_persist_dir[len - 1] == '/')
            uk_persist_dir[--len] = 0;
    }
    if (uk_persist_mkdir_p(uk_persist_dir)) return -1;
    for (i = 0; i < 3; i++) {
        snprintf(sub, sizeof(sub), "%s/%s", uk_persist_dir, trees[i]);
        if (uk_persist_mkdir_p(sub)) return -1;
    }
    snprintf(sub, sizeof(sub), "%s/.uk-persist", uk_persist_dir);
    if (access(sub, F_OK) &&
        uk_persist_write_atomic(sub, (const uint8_t *)"uk-persist-v1\n",
                                14, 0600))
        return -1;
    return 0;
}

/* 会话复位 (k_zero 钩子): 清会话表, 下一会话重新装入上层。
 * 持久目录指定本身跨会话保留 (宿主授权面)。 */
static void uk_persist_reset_session(void) {
    uk_persist_loaded = 0;
    uk_persist_load_failed = 0;
    uk_persist_used = 0;
    uk_wh_n = 0;
    memset(uk_persist_tracks, 0, sizeof(uk_persist_tracks));
}

/* 首次 syscall 前确保上层装入: 环境变量 UK_PERSIST_DIR 兜底指定
 * (CLI --persist-dir 优先, 已 set_dir 时不读环境)。装入失败响亮
 * 报告并关闭本层, 不冒充持久。 */
static void uk_persist_ensure(uk_kernel *k) {
    char sub[1024];
    if (uk_persist_loaded || uk_persist_load_failed) return;
    if (!uk_persist_active()) {
        const char *env = getenv("UK_PERSIST_DIR");
        /* "off" = 宿主显式关闭 (易失基线), 不是相对目录名 */
        if (!env || !*env || !strcmp(env, "off")) {
            uk_persist_loaded = 1; return;
        }
        if (uk_persist_set_dir(env)) {
            fprintf(stderr, "ukernel: UK_PERSIST_DIR %s unusable, "
                            "persistence OFF (loud)\n", env);
            uk_persist_dir[0] = 0;
            uk_persist_load_failed = 1;
            return;
        }
    }
    uk_persist_loaded = 1;
    snprintf(sub, sizeof(sub), "%s/whiteout", uk_persist_dir);
    uk_persist_load_whiteouts(sub, "");
    snprintf(sub, sizeof(sub), "%s/upper", uk_persist_dir);
    uk_persist_load_walk(k, sub, "");
    snprintf(sub, sizeof(sub), "%s/meta", uk_persist_dir);
    uk_persist_load_nodes(k, sub, ""); /* phase74 节点重建 */
    if (uk_persist_skipped || uk_wh_n)
        fprintf(stderr, "ukernel: persist upper loaded dir=%s "
                        "whiteouts=%d skipped=%llu used=%llu\n",
                uk_persist_dir, uk_wh_n,
                (unsigned long long)uk_persist_skipped,
                (unsigned long long)uk_persist_used);
}

/* 真机 v705 修复: JNI terminal 会话绑定持久上层。
 * 病灶: 本层只认 CLI --persist-dir / UK_PERSIST_DIR, 安卓侧
 * UkBridge.terminal 从未指定, guest 写只进 memfs, 每终端项
 * 独立 JNI 会话 k_zero 后丢失 (5.3 写 PASS / 5.4 下一会话
 * No such file)。修复: terminal 会话按 rootfs 派生 sibling
 * 上层 <rootfs>.uk-persist (与 rootfs 同在 app 私有 filesDir,
 * guest 路径树之外, guest 不可见不可达; 不写穿 lower)。
 * 优先级: 宿主已显式 set_dir (CLI --persist-dir) 或环境
 * UK_PERSIST_DIR (含 "off" 显式关闭) 时不派生, 尊重宿主。
 * 返回 1=本函数绑定 (会话后须 unbind 清全局, 防后续非
 * terminal JNI 运行误装上层/不同 rootfs 串扰), 0=宿主显式
 * 配置或关闭 (不接管), -1=派生失败 (调用方响亮报错,
 * 不静默降级易失冒充持久)。 */
static int uk_persist_bind_rootfs(const char *rootfs_host) {
    const char *env = getenv("UK_PERSIST_DIR");
    char derived[512];
    char *rp;
    int n;
    if (uk_persist_active()) return 0; /* 宿主已显式指定 */
    if (env && *env) return 0;         /* 环境指定或 off */
    if (!rootfs_host || !rootfs_host[0]) return -1;
    rp = realpath(rootfs_host, NULL);
    if (!rp) return -1;
    if (!strcmp(rp, "/")) { free(rp); return -1; } /* 不写宿主根 */
    n = snprintf(derived, sizeof(derived), "%s.uk-persist", rp);
    free(rp);
    if (n < 0 || (size_t)n >= sizeof(derived) ||
        (size_t)n >= sizeof(uk_persist_dir))
        return -1;
    uk_persist_reset_session();
    if (uk_persist_set_dir(derived)) {
        uk_persist_dir[0] = 0;
        return -1;
    }
    return 1;
}
/* 会话收尾: 全量 flush 落盘后清全局绑定 (下一会话按其
 * rootfs 重新派生装入, 不同 rootfs 互不串扰)。 */
static void uk_persist_unbind_rootfs(uk_kernel *k, int bound) {
    if (!bound) return;
    uk_persist_flush(k);
    uk_persist_dir[0] = 0;
    uk_persist_reset_session();
}

/* 工厂重置: 只清 <dir> 下 upper/whiteout/meta 三棵子树并重建,
 * 不动目录内其它内容; 与重启保留严格分开。返回 0 成功。 */
static int uk_persist_rm_rf(const char *path) {
    struct stat st;
    if (lstat(path, &st)) return errno == ENOENT ? 0 : -1;
    if (S_ISDIR(st.st_mode)) {
        DIR *d = opendir(path);
        struct dirent *de;
        if (!d) return -1;
        while ((de = readdir(d)) != NULL) {
            char sub[1024];
            if (!strcmp(de->d_name, ".") || !strcmp(de->d_name, ".."))
                continue;
            if (snprintf(sub, sizeof(sub), "%s/%s", path, de->d_name) >=
                (int)sizeof(sub)) { closedir(d); return -1; }
            if (uk_persist_rm_rf(sub)) { closedir(d); return -1; }
        }
        closedir(d);
        return rmdir(path) ? -1 : 0;
    }
    return unlink(path) ? -1 : 0;
}
static int uk_persist_factory_reset(const char *dir) {
    char sub[1024];
    const char *trees[3] = { "upper", "whiteout", "meta" };
    int i;
    if (!dir || !*dir || strlen(dir) >= sizeof(uk_persist_dir))
        return -1;
    snprintf(uk_persist_dir, sizeof(uk_persist_dir), "%s", dir);
    {
        size_t len = strlen(uk_persist_dir);
        while (len > 1 && uk_persist_dir[len - 1] == '/')
            uk_persist_dir[--len] = 0;
    }
    { struct stat st;  /* X1: 错路径不假成功不建目录 */
      if (stat(uk_persist_dir, &st) || !S_ISDIR(st.st_mode))
          return -1; }
    for (i = 0; i < 3; i++) {
        snprintf(sub, sizeof(sub), "%s/%s", uk_persist_dir, trees[i]);
        if (uk_persist_rm_rf(sub) || uk_persist_mkdir_p(sub)) return -1;
    }
    snprintf(sub, sizeof(sub), "%s/.uk-persist", uk_persist_dir);
    if (uk_persist_write_atomic(sub, (const uint8_t *)"uk-persist-v1\n",
                                14, 0600))
        return -1;
    uk_persist_reset_session();
    return 0;
}

/* overlay copy-up: 下层文件/目录/符号链接复制到 memfs 上层
 * (openat 写打开、rename/link/chmod 下层文件共用; 十九阶段 A
 * 大文件全量 copy-up, 如 dpkg status 87KiB)。已有上层条目
 * 直接返回; whiteout 遮蔽时不复活下层返回 -1; 下层不存在或
 * 超 UK_FILE_MAX 返回 -1 (调用方按 ENOENT/EROFS 如实处理)。 */
static int32_t uk_overlay_copyup(uk_kernel *k, const char *guest,
                                 const char *mpath) {
    int32_t fi = uk_file_find(k, mpath);
    char host[1024];
    struct stat st;
    if (fi >= 0) return fi;
    if (uk_persist_whiteouted(k, guest)) return -1;
    if (uk_host_resolve(k, guest, host, sizeof(host), 0) != 0 ||
        lstat(host, &st) != 0)
        return -1;
    if (S_ISDIR(st.st_mode)) {
        fi = uk_file_new(k, mpath,
                         k->pol ? uk_label_for_path(k->pol, guest) : 0);
        if (fi < 0) return -1;
        k->files[fi].mode = 0040000u | (uint32_t)(st.st_mode & 07777);
        k->files[fi].uid = (uint32_t)st.st_uid;
        k->files[fi].gid = (uint32_t)st.st_gid;
        return fi;
    }
    if (S_ISLNK(st.st_mode)) {
        char tgt[UK_FILESZ];
        ssize_t tn = readlink(host, tgt, sizeof(tgt) - 1);
        if (tn < 0) return -1;
        tgt[tn] = 0;
        { char san[UK_PATH_CAP];
          uk_sanitize_guest_path(k, tgt, san, sizeof(san));
          snprintf(tgt, sizeof(tgt), "%s", san);
          tn = (ssize_t)strlen(tgt); }
        fi = uk_file_new(k, mpath,
                         k->pol ? uk_label_for_path(k->pol, guest) : 0);
        if (fi < 0) return -1;
        k->files[fi].mode = 0120777u;
        memcpy(k->files[fi].data, tgt, (size_t)tn);
        k->files[fi].len = (uint32_t)tn;
        return fi;
    }
    if (!S_ISREG(st.st_mode) || st.st_size > (off_t)UK_FILE_MAX)
        return -1;
    {
        FILE *hf = fopen(host, "rb");
        if (!hf) return -1;
        fi = uk_file_new(k, mpath,
                         k->pol ? uk_label_for_path(k->pol, guest) : 0);
        if (fi < 0) { fclose(hf); return -1; }
        if (uk_file_ensure(&k->files[fi], (uint32_t)st.st_size)) {
            k->files[fi].used = 0; fclose(hf); return -1;
        }
        k->files[fi].len = (uint32_t)fread(k->files[fi].data, 1,
                                           (size_t)st.st_size, hf);
        fclose(hf);
        k->files[fi].mode = 0100000u | (uint32_t)(st.st_mode & 07777);
        k->files[fi].uid = (uint32_t)st.st_uid;
        k->files[fi].gid = (uint32_t)st.st_gid;
        return fi;
    }
}
