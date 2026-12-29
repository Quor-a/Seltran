/* uk_persist.inc — 持久文件系统 overlay 上层 (batch-080 方案 3+1,
 * batch-046 包管理面): rootfs 只读下层 + 宿主目录可写上层。
 * 由 ukernel.c 在 uk_f_slice.inc 之前 #include (同一翻译单元)。
 * GPL-3.0-or-later, 原创实现 (overlay/whiteout 借 Linux 语义不抄代码)。
 *
 * 布局 (宿主目录由 --persist-dir 或环境变量 UK_PERSIST_DIR 指定,
 * 安卓侧应指 app 私有 files 目录; 未指定时本层完全关闭, 既有
 * memfs 行为不变, 仅会话内 whiteout 仍生效):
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
 * - 上层装入受 UK_NFILE=1024 / UK_FILE_MAX 约束: 超限的上层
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
static int uk_wh_n;

/* 已落盘条目跟踪: 内容哈希+元数据未变则跳过重复写穿透 */
typedef struct {
    int used;
    char path[UK_PERSIST_MAXPATH];
    uint64_t hash;
    uint32_t mode, uid, gid, len;
    int64_t mtime_s, mtime_ns;
    char label[96]; /* phase20 策略线: guest 标签 (meta 旁路同源) */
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
    return 0;
}
static int uk_persist_type_excluded(uint32_t mode) {
    uint32_t t = mode & 0170000u;
    return t == 0140000u || t == 0020000u || t == 0060000u ||
           t == 0010000u; /* socket/字符/块/FIFO 节点不落上层 */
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
    int n = snprintf(out, cap, "%s/%s%s%s", uk_persist_dir, tree, mpath,
                     suffix ? suffix : "");
    return (n < 0 || (size_t)n >= cap) ? -1 : 0;
}

/* mkdir -p 宿主目录 (path 为目录本身); 已存在为目录即成功 */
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
            buf[i] = save;
        }
    }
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
    if (fchmod(fd, (mode_t)(perm & 07777)) || fsync(fd)) {
        close(fd); unlink(tmp); return -1;
    }
    if (close(fd)) { unlink(tmp); return -1; }
    if (rename(tmp, host)) { unlink(tmp); return -1; }
    uk_persist_fsync_dir_of(host);
    return 0;
}

/* ---- whiteout 会话表 ---- */
static int uk_wh_index(const char *mpath) {
    int i;
    for (i = 0; i < uk_wh_n; i++)
        if (!strcmp(uk_wh_paths[i], mpath)) return i;
    return -1;
}
static void uk_wh_add(const char *mpath) {
    if (uk_wh_index(mpath) >= 0) return;
    if (uk_wh_n >= UK_PERSIST_NWH) {
        fprintf(stderr, "ukernel: persist whiteout table full, %s "
                        "not recorded (loud)\n", mpath);
        uk_persist_errors++;
        return;
    }
    snprintf(uk_wh_paths[uk_wh_n], UK_PERSIST_MAXPATH, "%s", mpath);
    uk_wh_n++;
}
static void uk_wh_remove(const char *mpath) {
    int i = uk_wh_index(mpath);
    if (i < 0) return;
    uk_wh_n--;
    if (i != uk_wh_n)
        memcpy(uk_wh_paths[i], uk_wh_paths[uk_wh_n], UK_PERSIST_MAXPATH);
}
/* guest 路径是否被 whiteout 遮蔽 (含祖先目录 whiteout) */
static int uk_persist_whiteouted(uk_kernel *k, const char *guest) {
    char mpath[UK_PATH_CAP];
    size_t len;
    int i;
    uk_memfs_path(k, guest, mpath, sizeof(mpath));
    for (i = 0; i < uk_wh_n; i++) {
        len = strlen(uk_wh_paths[i]);
        if (!strcmp(mpath, uk_wh_paths[i])) return 1;
        if (!strncmp(mpath, uk_wh_paths[i], len) && mpath[len] == '/')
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
    if (uk_host_resolve(k, guest, host, sizeof(host), 0) != 0) return 0;
    return lstat(host, &st) == 0;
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
    char host[1024], text[320];
    int n;
    if (uk_persist_host(host, sizeof(host), "meta", f->path, ".ukmeta"))
        return -1;
    n = snprintf(text, sizeof(text),
                 "mode=%o uid=%u gid=%u mtime=%lld.%09lld label=%s\n",
                 f->mode, f->uid, f->gid,
                 (long long)f->mtime_s, (long long)f->mtime_ns,
                 uk_persist_guest_label(k, f));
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
static int uk_restorecon_vfs_apply(uk_kernel *k, int dry_run,
                                   uk_restorecon_stats *stats,
                                   uint32_t *skipped_pats) {
    uk_filecon_ent *tab;
    const char **paths, **cur;
    uint32_t i, ntab = 0, n = 0, skipped = 0;
    if (!k->guest_pol) return -1;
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
    paths = (const char **)xmalloc(sizeof(*paths) * UK_NFILE);
    cur = (const char **)xmalloc(sizeof(*cur) * UK_NFILE);
    for (i = 0; i < UK_NFILE; i++) {
        if (!k->files[i].used) continue;
        paths[n] = k->files[i].path;
        cur[n] = k->files[i].guest_label[0]
               ? k->files[i].guest_label : NULL;
        n++;
    }
    uk_restorecon_apply(tab, ntab, paths, cur, n, dry_run,
                        uk_restorecon_vfs_sink, k, stats);
    free(tab); free((void *)paths); free((void *)cur);
    if (skipped_pats) *skipped_pats = skipped;
    return 0;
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
        uk_persist_type_excluded(f->mode))
        return 0;
    type = f->mode & 0170000u;
    t = uk_persist_track_find(f->path);
    if (!force && type != 0040000u && type != 0120000u &&
        f->len > (1u << 20) && t && f->len >= t->len &&
        f->len - t->len < (1u << 20))
        return 0; /* 大文件节流 defer, 强制点落盘 */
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
                             ".ukwh")) {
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
    if (uk_persist_active()) {
        char host[1024];
        struct stat st;
        if (!uk_persist_host(host, sizeof(host), "upper", mpath, "")) {
            if (lstat(host, &st) == 0) {
                if (S_ISDIR(st.st_mode)) (void)rmdir(host);
                else unlink(host);
                uk_persist_fsync_dir_of(host);
            }
        }
        if (!uk_persist_host(host, sizeof(host), "meta", mpath,
                             ".ukmeta")) {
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
    if (lower) uk_wh_add(mpath);
    else uk_wh_remove(mpath);
    uk_persist_track_drop(mpath);
}

/* rename 落上层: 上层旧条目宿主 rename 原子迁移 (含 meta);
 * 上层无旧条目 (下层 copy-up 形) 则把新条目写穿透;
 * 旧名下层存在立 whiteout, 新名 whiteout 清除。 */
static void uk_persist_rename(uk_kernel *k, const char *old_mpath,
                              const char *new_mpath) {
    int32_t fi;
    if (!uk_persist_active() || uk_persist_excluded(new_mpath)) {
        /* persist 关闭: 会话 whiteout 仍维护遮蔽语义 */
        if (uk_persist_lower_exists(k, old_mpath)) uk_wh_add(old_mpath);
        uk_wh_remove(new_mpath);
        fi = uk_file_find(k, new_mpath); /* phase20: 会话内同样重推导标签 */
        if (fi >= 0) {
            k->files[fi].guest_label[0] = 0;
            (void)uk_persist_guest_label(k, &k->files[fi]);
        }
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
        if (fi >= 0 && uk_persist_sync_force(k, fi) == 0 && have_upper) {
            char om2[1024];
            unlink(oh);
            if (!uk_persist_host(om2, sizeof(om2), "meta", old_mpath,
                                 ".ukmeta"))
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
            if (fi >= 0) (void)uk_persist_sync_force(k, fi);
        }
    }
    /* 旧名遮蔽/新名清除 (delete 逻辑的 whiteout 半边) */
    if (uk_persist_lower_exists(k, old_mpath)) {
        char wh[1024];
        uk_wh_add(old_mpath);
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
    /* phase20 策略线: rename 后 guest 标签按新路径 filecon 重推导
     * 并写穿透 meta (跨目录移动不带旧标签冒充); guest 策略 absent
     * 时清标如实登记 "-"。 */
    fi = uk_file_find(k, new_mpath);
    if (fi >= 0) {
        k->files[fi].guest_label[0] = 0;
        (void)uk_persist_guest_label(k, &k->files[fi]);
        (void)uk_persist_sync_force(k, fi);
    }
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
        if (uk_file_find(k, path) < 0)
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
    char host[1024], text[384];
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
          } }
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
        if (snprintf(mpath, sizeof(mpath), "%s/%s", mprefix,
                     de->d_name) >= (int)sizeof(mpath) ||
            snprintf(host, sizeof(host), "%s/%s", hostdir,
                     de->d_name) >= (int)sizeof(host)) {
            uk_persist_skipped++;
            continue;
        }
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
            char sub[UK_PERSIST_MAXPATH];
            if (snprintf(sub, sizeof(sub), "%s/%s", mprefix,
                         de->d_name) < (int)sizeof(sub))
                uk_persist_load_whiteouts(host, sub);
            continue;
        }
        nl = strlen(de->d_name);
        if (nl <= 5 || strcmp(de->d_name + nl - 5, ".ukwh")) continue;
        if (snprintf(mpath, sizeof(mpath), "%s/%.*s", mprefix,
                     (int)(nl - 5), de->d_name) >= (int)sizeof(mpath))
            continue;
        uk_wh_add(mpath);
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
        if (!env || !*env) { uk_persist_loaded = 1; return; }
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
    if (uk_persist_skipped || uk_wh_n)
        fprintf(stderr, "ukernel: persist upper loaded dir=%s "
                        "whiteouts=%d skipped=%llu used=%llu\n",
                uk_persist_dir, uk_wh_n,
                (unsigned long long)uk_persist_skipped,
                (unsigned long long)uk_persist_used);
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
