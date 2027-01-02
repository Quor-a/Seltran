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
 * 第十九阶段 A: memfs 动态扩容 (单文件 UK_FILE_MAX=512MiB,
 * 文件表按需倍增到 UK_NFILE_MAX=131072) 后本层即宿主后备:
 * 上层大文件装入/copy-up 不再 8KiB 截断; 写穿透对 >1MiB 文件
 * 节流 (增长满 1MiB 才落盘, 避免 apt lists 逐块写平方级全量
 * 重写), fsync/flush/close/rename 强制落盘, 崩溃语义同真 fs
 * (未 fsync 的尾部可丢)。
 *
 * 诚实限制 (继承 memfs 载体, 本层不冒充突破):
 * - 上层装入受文件表动态扩容 (inode-p0 phase1, 上限
 *   UK_NFILE_MAX) / UK_FILE_MAX 约束: 超限的上层
 *   文件加载时跳过并响亮计数 (不截断冒充)。
 * - hardlink 上层各存一份内容副本; rootfs-boot phase33 起
 *   linkgrp 随 meta 落盘, 重启后同组 nlink/ino 与组同步
 *   (内容/xattr) 恢复, ino 跨重启稳定; phase34 起 meta
 *   附 ctime/fhash, flush 中途崩溃致组员副本分叉时装载
 *   按组对账收敛 (在途写优先, 其次 ctime/mtime 最新),
 *   退出 flush 治愈落盘。
 * - opaque 目录 (RW-DELETE phase1 销账): 删/rename 走下层
 *   目录后同名重建时逐项 whiteout 旧子项, 不复活; 祖先
 *   whiteout 直达遮蔽维持。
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
#define UK_PERSIST_NTRACK 1024 /* inode-p0 phase2: 初始容量 */
#define UK_PERSIST_NTRACK_MAX 1048576 /* inode-p0 phase2 资源保护上限 */
#define UK_PERSIST_NWH 512 /* inode-p0 phase2B: 初始容量, 动态倍增 */
#define UK_PERSIST_NWH_MAX 1048576 /* inode-p0 phase2B 资源保护上限 */

static char uk_persist_dir[448];     /* 空 = 未指定 (层关闭) */
static int uk_persist_loaded;        /* 本会话已装入上层 */
static int uk_persist_load_failed;   /* 装入失败已响亮报告, 不重试刷屏 */
static uint64_t uk_persist_used;     /* 上层内容字节账本 (配额) */
static uint64_t uk_persist_writes;   /* 落盘次数 (诊断) */
static uint64_t uk_persist_errors;  /* 写回失败次数 (响亮计数) */
static uint64_t uk_persist_skipped;  /* 加载跳过 (超限/超表) 计数 */
static unsigned uk_persist_tmp_ctr;

/* 会话 whiteout 表 (memfs 路径; persist 关闭时仅会话内生效)。
 * inode-p0 phase2B: 旧固定 512 槽, 删下层文件超 512 个后
 * whiteout 不入账、下层文件当场+重启复活 (探针删 600 复活
 * 88)。现六数组指针化动态倍增 (初始 512, 上限
 * UK_PERSIST_NWH_MAX, env UK_WH_CAP_MAX 可下调), 扩容失败/
 * 触上限才响亮拒记。单实例模型同 files 表。只放行。 */
static char (*uk_wh_paths)[UK_PERSIST_MAXPATH];
/* linux_kernel phase28: whiteout 挂载内容盖章 (同 uk_file
 * mnt_id/mnt_below_id 口径), 子 ns 私有挂载内外 whiteout
 * 互不遮蔽对方视图。 */
static uint32_t *uk_wh_mnt_id;
static uint32_t *uk_wh_below_id;
/* rootfs-boot phase66: whiteout 下层身份缓存 (lstat
 * dev/ino/mode)。删下层一名后余名 nlink 对账用;
 * 立 whiteout 时采样, 装入面懒采样 (下层名宿主仍在),
 * 目录 rename 迁 whiteout 路径后缓存不串身份。 */
static uint64_t *uk_wh_lower_dev;
static uint64_t *uk_wh_lower_ino;
static uint32_t *uk_wh_lower_mode;
static int uk_wh_n;
static int uk_wh_cap; /* inode-p0 phase2B 当前容量 */
static int uk_wh_grow2b(void) {
    int limit = UK_PERSIST_NWH_MAX, ncap;
    const char *e = getenv("UK_WH_CAP_MAX");
    char (*np)[UK_PERSIST_MAXPATH];
    uint32_t *a, *b, *c;
    uint64_t *d, *f;
    if (e && *e) {
        char *end = NULL;
        long v = strtol(e, &end, 10);
        if (end == e || v < UK_PERSIST_NWH)
            fprintf(stderr, "ukernel: UK_WH_CAP_MAX=%s invalid, "
                    "using %d (loud)\n", e, UK_PERSIST_NWH_MAX);
        else
            limit = v > UK_PERSIST_NWH_MAX ? UK_PERSIST_NWH_MAX
                                           : (int)v;
    }
    if (uk_wh_cap >= limit) {
        fprintf(stderr, "ukernel: whiteout table at cap %d "
                "(limit %d), not recorded (loud)\n",
                uk_wh_cap, limit);
        return 0;
    }
    ncap = uk_wh_cap ? uk_wh_cap * 2 : UK_PERSIST_NWH;
    if (ncap > limit) ncap = limit;
    np = realloc(uk_wh_paths, (size_t)ncap * sizeof(*np));
    a = realloc(uk_wh_mnt_id, (size_t)ncap * sizeof(*a));
    b = realloc(uk_wh_below_id, (size_t)ncap * sizeof(*b));
    c = realloc(uk_wh_lower_mode, (size_t)ncap * sizeof(*c));
    d = realloc(uk_wh_lower_dev, (size_t)ncap * sizeof(*d));
    f = realloc(uk_wh_lower_ino, (size_t)ncap * sizeof(*f));
    if (!np || !a || !b || !c || !d || !f) {
        /* 部分 realloc 已生效指针仍有效, 容量不发布则新槽
         * 不用, 旧账完整; 响亮登记。 */
        if (np) uk_wh_paths = np;
        if (a) uk_wh_mnt_id = a;
        if (b) uk_wh_below_id = b;
        if (c) uk_wh_lower_mode = c;
        if (d) uk_wh_lower_dev = d;
        if (f) uk_wh_lower_ino = f;
        fprintf(stderr, "ukernel: whiteout table grow %d->%d "
                "alloc failed (loud)\n", uk_wh_cap, ncap);
        return 0;
    }
    uk_wh_paths = np; uk_wh_mnt_id = a; uk_wh_below_id = b;
    uk_wh_lower_mode = c; uk_wh_lower_dev = d; uk_wh_lower_ino = f;
    memset(uk_wh_paths + uk_wh_cap, 0,
           (size_t)(ncap - uk_wh_cap) * sizeof(*np));
    memset(uk_wh_mnt_id + uk_wh_cap, 0,
           (size_t)(ncap - uk_wh_cap) * sizeof(*a));
    memset(uk_wh_below_id + uk_wh_cap, 0,
           (size_t)(ncap - uk_wh_cap) * sizeof(*b));
    memset(uk_wh_lower_mode + uk_wh_cap, 0,
           (size_t)(ncap - uk_wh_cap) * sizeof(*c));
    memset(uk_wh_lower_dev + uk_wh_cap, 0,
           (size_t)(ncap - uk_wh_cap) * sizeof(*d));
    memset(uk_wh_lower_ino + uk_wh_cap, 0,
           (size_t)(ncap - uk_wh_cap) * sizeof(*f));
    fprintf(stderr, "ukernel: whiteout table grown %d->%d\n",
            uk_wh_cap, ncap);
    uk_wh_cap = ncap;
    return 1;
}
/* rootfs-boot phase66: rename 覆盖销毁的下层名账本。
 * 被覆盖名随即被源身份占用, 不能立 whiteout (会遮新名),
 * 余名 nlink 对账靠本账本按身份递减; 持久文件
 * <persist>/.uk-destroyed66 跨重启同源。 */
#define UK_DESTROYED_N 512 /* inode-p0 phase2: 初始容量 */
#define UK_DESTROYED_MAX 1048576 /* inode-p0 phase2 资源保护上限 */
/* inode-p0 phase2: 旧固定 512 槽, 装入/新增超 512 条
 * 销毁账本条目被丢弃 (探针预置 600 条装入 skipped=88),
 * 余名 nlink 对账少扣、跨重启账本缩水。现六数组指针化
 * 动态倍增 (同 whiteout phase2B 口径, env
 * UK_DESTROYED_CAP_MAX 可下调), 扩容失败/触上限才响亮
 * 拒记。单实例模型同 files 表。只放行。 */
static char (*uk_destroyed_paths)[UK_PERSIST_MAXPATH];
static uint64_t *uk_destroyed_dev;
static uint64_t *uk_destroyed_ino;
static uint32_t *uk_destroyed_mode;
static uint32_t *uk_destroyed_mnt_id;
static uint32_t *uk_destroyed_below_id;
static int uk_destroyed_n;
static int uk_destroyed_cap; /* inode-p0 phase2 当前容量 */
static int uk_destroyed_grow2(void) {
    int limit = UK_DESTROYED_MAX, ncap;
    const char *e = getenv("UK_DESTROYED_CAP_MAX");
    char (*np)[UK_PERSIST_MAXPATH];
    uint64_t *a, *b;
    uint32_t *c, *d, *f;
    if (e && *e) {
        char *end = NULL;
        long v = strtol(e, &end, 10);
        if (end == e || v < UK_DESTROYED_N)
            fprintf(stderr, "ukernel: UK_DESTROYED_CAP_MAX=%s "
                    "invalid, using %d (loud)\n", e,
                    UK_DESTROYED_MAX);
        else
            limit = v > UK_DESTROYED_MAX ? UK_DESTROYED_MAX
                                          : (int)v;
    }
    if (uk_destroyed_cap >= limit) {
        fprintf(stderr, "ukernel: destroyed ledger at cap %d "
                "(limit %d), not recorded (loud)\n",
                uk_destroyed_cap, limit);
        return 0;
    }
    ncap = uk_destroyed_cap ? uk_destroyed_cap * 2
                             : UK_DESTROYED_N;
    if (ncap > limit) ncap = limit;
    np = realloc(uk_destroyed_paths, (size_t)ncap * sizeof(*np));
    a = realloc(uk_destroyed_dev, (size_t)ncap * sizeof(*a));
    b = realloc(uk_destroyed_ino, (size_t)ncap * sizeof(*b));
    c = realloc(uk_destroyed_mode, (size_t)ncap * sizeof(*c));
    d = realloc(uk_destroyed_mnt_id, (size_t)ncap * sizeof(*d));
    f = realloc(uk_destroyed_below_id, (size_t)ncap * sizeof(*f));
    if (!np || !a || !b || !c || !d || !f) {
        if (np) uk_destroyed_paths = np;
        if (a) uk_destroyed_dev = a;
        if (b) uk_destroyed_ino = b;
        if (c) uk_destroyed_mode = c;
        if (d) uk_destroyed_mnt_id = d;
        if (f) uk_destroyed_below_id = f;
        fprintf(stderr, "ukernel: destroyed ledger grow %d->%d "
                "alloc failed (loud)\n", uk_destroyed_cap, ncap);
        return 0;
    }
    uk_destroyed_paths = np; uk_destroyed_dev = a;
    uk_destroyed_ino = b; uk_destroyed_mode = c;
    uk_destroyed_mnt_id = d; uk_destroyed_below_id = f;
    memset(uk_destroyed_paths + uk_destroyed_cap, 0,
           (size_t)(ncap - uk_destroyed_cap) * sizeof(*np));
    memset(uk_destroyed_dev + uk_destroyed_cap, 0,
           (size_t)(ncap - uk_destroyed_cap) * sizeof(*a));
    memset(uk_destroyed_ino + uk_destroyed_cap, 0,
           (size_t)(ncap - uk_destroyed_cap) * sizeof(*b));
    memset(uk_destroyed_mode + uk_destroyed_cap, 0,
           (size_t)(ncap - uk_destroyed_cap) * sizeof(*c));
    memset(uk_destroyed_mnt_id + uk_destroyed_cap, 0,
           (size_t)(ncap - uk_destroyed_cap) * sizeof(*d));
    memset(uk_destroyed_below_id + uk_destroyed_cap, 0,
           (size_t)(ncap - uk_destroyed_cap) * sizeof(*f));
    fprintf(stderr, "ukernel: destroyed ledger grown %d->%d\n",
            uk_destroyed_cap, ncap);
    uk_destroyed_cap = ncap;
    return 1;
}

/* 已落盘条目跟踪: 内容哈希+元数据未变则跳过重复写穿透 */
typedef struct {
    int used;
    char path[UK_PERSIST_MAXPATH];
    uint64_t hash;
    uint32_t mode, uid, gid, len;
    uint32_t rdev; /* phase74: 节点 dev_t 跟踪 (meta 同源) */
    int64_t mtime_s, mtime_ns;
    int64_t atime_s, atime_ns; /* rootfs-boot phase35: atime 面 */
    char label[96]; /* phase20 策略线: guest 标签 (meta 旁路同源) */
    uint64_t xfp; /* rootfs-boot phase32: 通用 xattr 指纹 (meta xattr 行同源) */
    uint32_t nlink, link_grp; /* phase33: 硬链接组面 (meta linkgrp 同源) */
    uint64_t lower_dev, lower_ino; /* guest phase59: copy-up 下层身份 (meta lower 同源) */
    int64_t last_ms; /* P0 apt: 上次落盘墙钟, 写穿透节流 */
} uk_persist_track;
/* inode-p0 phase2: 旧固定 1024 槽, Go 解包万级文件
 * persist 跟踪溢出后配额 used 少记、flush 重写。现指针化
 * 动态倍增 (env UK_TRACK_CAP_MAX 可下调)。只放行。 */
static uk_persist_track *uk_persist_tracks;
static int uk_persist_track_cap; /* inode-p0 phase2 当前容量 */

/* phase-X (Seltran): 跟踪表路径哈希索引 (开放寻址线性探测).
 * 旧线性扫 cap 槽 strcmp 大 overlay 下每次 sync/flush O(n^2);
 * 索引按 path 哈希直查 O(1), 容量随跟踪表倍增, 删除置墓碑 (-2),
 * 扩容/批量改名后重建。 */
#define UK_PERSIST_THASH 16384u

static int32_t *uk_persist_thash;
static uint32_t uk_persist_thash_cap;
static int uk_persist_thash_ready;

static int uk_persist_tables_ensure(void) {
    if (!uk_persist_thash) {
        uk_persist_thash = (int32_t *)malloc(sizeof(int32_t) * UK_PERSIST_THASH);
        if (!uk_persist_thash) return -1;
        uk_persist_thash_cap = UK_PERSIST_THASH;
        uk_persist_thash_ready = 0;
    }
    return 0;
}
static uint32_t uk_persist_path_hash(const char *s) {
    uint32_t h = 2166136261u;
    while (*s) { h ^= (uint32_t)(uint8_t)*s++; h *= 16777619u; }
    return h;
}
static void uk_persist_thash_clear(void) {
    if (uk_persist_tables_ensure() != 0) {
        uk_persist_thash_ready = 0; return;
    }
    memset(uk_persist_thash, 0xFF, sizeof(int32_t) * uk_persist_thash_cap);
    uk_persist_thash_ready = 1;
}
static void uk_persist_thash_put(int32_t idx) {
    uint32_t mask, i, n;
    uint32_t tomb = 0xFFFFFFFFu;
    if (!uk_persist_thash_ready) uk_persist_thash_clear();
    if (!uk_persist_thash_ready) return;
    mask = uk_persist_thash_cap - 1;
    i = uk_persist_path_hash(uk_persist_tracks[idx].path) & mask;
    for (n = 0; n < uk_persist_thash_cap; n++, i = (i + 1) & mask) {
        int32_t v = uk_persist_thash[i];
        if (v == -1) break;
        if (v == -2) { if (tomb == 0xFFFFFFFFu) tomb = i; continue; }
        if (v == idx) return;
    }
    if (tomb != 0xFFFFFFFFu) i = tomb;
    uk_persist_thash[i] = idx;
}
static void uk_persist_thash_del(int32_t idx) {
    uint32_t mask, i, n;
    if (!uk_persist_thash_ready) return;
    mask = uk_persist_thash_cap - 1;
    i = uk_persist_path_hash(uk_persist_tracks[idx].path) & mask;
    for (n = 0; n < uk_persist_thash_cap; n++, i = (i + 1) & mask) {
        int32_t v = uk_persist_thash[i];
        if (v == -1) return;
        if (v == idx) { uk_persist_thash[i] = -2; return; }
    }
}
static void uk_persist_thash_rebuild(void) {
    uint32_t i, need;
    if (uk_persist_tables_ensure() != 0) {
        uk_persist_thash_ready = 0; return;
    }
    need = uk_persist_track_cap > 0
               ? (uint32_t)uk_persist_track_cap * 2u : UK_PERSIST_THASH;
    if (need < UK_PERSIST_THASH) need = UK_PERSIST_THASH;
    if (need > uk_persist_thash_cap) {
        uint32_t ncap = uk_persist_thash_cap ? uk_persist_thash_cap : UK_PERSIST_THASH;
        int32_t *nh;
        while (ncap < need) ncap <<= 1;
        nh = (int32_t *)realloc(uk_persist_thash, sizeof(int32_t) * ncap);
        if (nh) { uk_persist_thash = nh; uk_persist_thash_cap = ncap; }
    }
    uk_persist_thash_clear();
    if (!uk_persist_thash_ready) return;
    for (i = 0; i < (uint32_t)uk_persist_track_cap; i++)
        if (uk_persist_tracks[i].used) uk_persist_thash_put((int32_t)i);
}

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
    /* init-boot phase50: mpath 为 abs 形, 只按挂载 abs
     * 快照 guest_abs 判定 (空回落 guest); 旧面 root_prefix
     * 展开形两查使新根内 /run 条目误判外层 tmpfs 内容
     * 不落盘/不立 whiteout。 */
    int i;
    for (i = 0; i < UK_NMOUNT; i++) {
        const char *cand;
        size_t gl;
        if (!k->mounts[i].used) continue;
        cand = k->mounts[i].guest_abs[0] ? k->mounts[i].guest_abs
                                         : k->mounts[i].guest;
        gl = strlen(cand);
        if (!strncmp(mpath, cand, gl) &&
            (mpath[gl] == '/' || mpath[gl] == 0))
            return 1;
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
            /* guest phase141: upper 父目录链不再用 0700 硬编码。
             * 旧实现 mkdir(0700) 给 /usr、/usr/lib、/usr/bin、/tmp 的
             * upper 覆盖层建了 0700 父目录（写入触发 copy-up 时由
             * uk_persist_parent_p 隐式建，且无 meta 记录 guest mode），
             * 下次会话装载回读 st_mode=0700 -> Guest 内 _apt 等非 root
             * 身份无法遍历父目录 EACCES（APT 自动验签 rc100
             * "Couldn't execute /usr/bin/apt-key"）。目录 0755 可遍历，
             * guest 自设 0700 仍由 sync 的 chmod(f->mode) 落盘保真。 */
            if (mkdir(buf, 0755) && errno != EEXIST) return -1;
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

/* pip-temp round3: meta/whiteout 空目录剪枝。guest 整树
 * 删除只删 .ukmeta/.ukwh 文件, 为落盘 mkdir -p 造的
 * 祖先目录 (meta/tmp/pip-build-xyz/sub 等) 无 guest
 * 语义却逐轮线性积存 (测试员 round1/2 实测)。删标记
 * 文件后向上 rmdir 空祖先, 止于树根 (不删 meta/
 * whiteout 本身)、非空或非目录即停 (rmdir 对符号
 * 链接/非空自会失败, 不跟随不误删); upper 祖先对应
 * 仍在的 guest 目录不剪。 */
static void uk_persist_prune_parents3(const char *hostfile,
                                      const char *tree) {
    char buf[1024], root[1024];
    char *sl;
    if (!uk_persist_active() ||
        strlen(hostfile) >= sizeof(buf) ||
        snprintf(root, sizeof(root), "%s/%s", uk_persist_dir,
                 tree) >= (int)sizeof(root))
        return;
    snprintf(buf, sizeof(buf), "%s", hostfile);
    for (;;) {
        sl = strrchr(buf, '/');
        if (!sl || sl == buf) return;
        *sl = 0;
        if (!strcmp(buf, root) ||
            strncmp(buf, root, strlen(root)) ||
            buf[strlen(root)] != '/')
            return;
        if (rmdir(buf)) return; /* 非空/非目录: 停 */
    }
}
/* pip-temp round3: 装入前清既有空目录积存 (旧轮次
 * 残留), 只剪 meta/whiteout 两棵无语义空目录, 不跟
 * 符号链接, 有标记文件的目录保留。 */
static void uk_persist_prune_tree3(const char *hostdir, int depth) {
    DIR *d;
    struct dirent *de;
    if (depth > 32) return;
    d = opendir(hostdir);
    if (!d) return;
    while ((de = readdir(d)) != NULL) {
        char child[1024];
        struct stat st;
        if (!strcmp(de->d_name, ".") || !strcmp(de->d_name, ".."))
            continue;
        if (snprintf(child, sizeof(child), "%s/%s", hostdir,
                     de->d_name) >= (int)sizeof(child))
            continue;
        if (lstat(child, &st) == 0 && S_ISDIR(st.st_mode)) {
            uk_persist_prune_tree3(child, depth + 1);
            (void)rmdir(child); /* 空才成 */
        }
    }
    closedir(d);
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
/* inode-p0 phase4B: whiteout 祖先查询与 destroyed 去重
 * 哈希索引。phase3B 登记 whiteout/destroyed 查询线性扫
 * 随 1M 容量放大: uk_persist_whiteouted 每查 O(uk_wh_n)
 * (目录列举逐条查 = O(条目 x whiteout)), destroyed_add
 * 去重 O(uk_destroyed_n)。现开放寻址索引 (条目下标+1,
 * -1 墓碑, 负载 >1/2 倍增重哈希), n>=64 才建, 分配
 * 失败回落线性扫 (正确性不依赖索引); 候选逐个回表
 * strcmp 复核, 陈旧槽 (会话重置/swap-remove) 不误判。
 * whiteout 键为有效路径 (shadow 形取 gen 后路径, 坏形
 * 不入索引同线性面跳过), 查询按 mpath 祖先前缀逐个
 * 探槽 (根前缀只认 mpath="/" 本身, 同线性面 wp="/"
 * 不遮子路径口径); shadow live 与盖章可见性仍逐候选
 * 现查。只放行。 */
typedef struct {
    int32_t *slots; int cap; int used; int tomb;
    int built; int failed;
} uk_path_idx4b;
static uk_path_idx4b uk_wh_idx4b, uk_destroyed_idx4b;
static const char *uk_wh_eff_key4b(int i) {
    const char *wp = uk_wh_paths[i];
    if (wp[0] != '\001') return wp;
    wp++;
    if (strncmp(wp, "ukshadow", 8)) return NULL;
    wp += 8;
    if (!*wp || *wp < '0' || *wp > '9') return NULL;
    while (*wp >= '0' && *wp <= '9') wp++;
    if (*wp != '/') return NULL;
    return wp;
}
static const char *uk_idx_key4b(int kind, int i) {
    return kind ? uk_destroyed_paths[i] : uk_wh_eff_key4b(i);
}
static uint32_t uk_path_hash4b(const char *s, size_t len) {
    uint32_t h = 2166136261u; size_t j;
    for (j = 0; j < len; j++) { h ^= (uint8_t)s[j]; h *= 16777619u; }
    return h;
}
static void uk_idx_clear4b(uk_path_idx4b *ix) {
    if (ix->slots) memset(ix->slots, 0, (size_t)ix->cap * sizeof(int32_t));
    ix->used = ix->tomb = 0;
}
static int uk_idx_rehash4b(uk_path_idx4b *ix, int kind, int n, int ncap) {
    int32_t *ns = calloc((size_t)ncap, sizeof(int32_t));
    int i, mask = ncap - 1;
    if (!ns) return 0;
    for (i = 0; i < n; i++) {
        const char *key = uk_idx_key4b(kind, i);
        int pos;
        if (!key) continue;
        pos = (int)(uk_path_hash4b(key, strlen(key)) & (uint32_t)mask);
        while (ns[pos]) pos = (pos + 1) & mask;
        ns[pos] = i + 1;
    }
    free(ix->slots); ix->slots = ns; ix->cap = ncap;
    ix->used = n; ix->tomb = 0; ix->built = 1;
    return 1;
}
static int uk_idx_ensure4b(uk_path_idx4b *ix, int kind, int n) {
    int ncap = 128;
    if (ix->built) return 1;
    if (ix->failed || n < 64) return 0;
    while (ncap < n * 2) ncap *= 2;
    if (!uk_idx_rehash4b(ix, kind, n, ncap)) { ix->failed = 1; return 0; }
    return 1;
}
static void uk_idx_insert4b(uk_path_idx4b *ix, int kind, int n, int entry) {
    const char *key;
    int pos, mask, first_tomb = -1;
    if (!ix->built) { uk_idx_ensure4b(ix, kind, n); return; }
    if ((ix->used + ix->tomb + 1) * 2 > ix->cap &&
        !uk_idx_rehash4b(ix, kind, n, ix->cap * 2)) {
        /* 重哈希失败: 弃索引回落线性, 不丢账 */
        free(ix->slots); ix->slots = NULL; ix->cap = 0;
        ix->built = 0; ix->failed = 1; return;
    }
    key = uk_idx_key4b(kind, entry);
    if (!key) return;
    mask = ix->cap - 1;
    pos = (int)(uk_path_hash4b(key, strlen(key)) & (uint32_t)mask);
    while (ix->slots[pos]) {
        if (ix->slots[pos] == entry + 1) return;
        if (ix->slots[pos] < 0 && first_tomb < 0) first_tomb = pos;
        pos = (pos + 1) & mask;
    }
    if (first_tomb >= 0) { pos = first_tomb; ix->tomb--; }
    ix->slots[pos] = entry + 1; ix->used++;
}
/* 探槽迭代: state 首调传 -1, 回候选条目下标或 -1 终了。
 * 候选须调用方回表复核 (陈旧槽/同键多条目)。 */
static int uk_idx_next4b(uk_path_idx4b *ix, const char *key, size_t len,
                         int *state) {
    int mask = ix->cap - 1, pos;
    if (*state < 0)
        pos = (int)(uk_path_hash4b(key, len) & (uint32_t)mask);
    else
        pos = (*state + 1) & mask;
    while (ix->slots[pos]) {
        int32_t v = ix->slots[pos];
        if (v > 0) { *state = pos; return v - 1; }
        pos = (pos + 1) & mask;
    }
    *state = pos;
    return -1;
}
/* inode-p0 phase8B: whiteout 下层身份索引。nlink 对账
 * whiteout 段旧面每 stat(nlink>1) 全扫 uk_wh_n 逐条
 * 懒采样+比 (dev,ino), dpkg 批量删后 whiteout 万级、
 * 硬链名 stat 密集时 O(whiteout) 每查。已采样条目
 * 身份 (dev,ino) 入账后不变: 开放寻址哈希按身份收窄
 * 候选, 候选逐个回表复核身份+盖章可见性+类型;
 * 未采样条目 (装入面/下层暂缺) 每查仍扫未采样段并
 * 懒采样, 采样成功即入索引 (uk_wh_sample_lower 钩子),
 * 结果口径不变。add 采样后入索引、remove 删槽+
 * swap 末条目改槽、会话复位清槽; shadow 条目不入
 * 索引同旧面跳过。n>=64 才建, 分配失败回落线性扫,
 * 正确性不依赖索引。只放行。 */
static struct {
    int32_t *slots; int cap; int used; int tomb;
    int built; int failed;
} uk_wh_id_idx8b;
static uint32_t uk_wh_id_hash8b(uint64_t dev, uint64_t ino) {
    uint64_t h = dev * 0x9e3779b97f4a7c15ull ^ ino;
    h ^= h >> 29; h *= 0xbf58476d1ce4e5b9ull; h ^= h >> 32;
    return (uint32_t)h;
}
static int uk_wh_id_eligible8b(int i) {
    return i >= 0 && i < uk_wh_n && uk_wh_paths[i][0] != '\001' &&
           uk_wh_lower_ino[i] != 0;
}
static int uk_wh_id_rehash8b(int ncap) {
    int32_t *ns = calloc((size_t)ncap, sizeof(int32_t));
    int i, mask = ncap - 1, used = 0;
    if (!ns) return 0;
    for (i = 0; i < uk_wh_n; i++) {
        int pos;
        if (!uk_wh_id_eligible8b(i)) continue;
        pos = (int)(uk_wh_id_hash8b(uk_wh_lower_dev[i],
                    uk_wh_lower_ino[i]) & (uint32_t)mask);
        while (ns[pos]) pos = (pos + 1) & mask;
        ns[pos] = i + 1; used++;
    }
    free(uk_wh_id_idx8b.slots);
    uk_wh_id_idx8b.slots = ns; uk_wh_id_idx8b.cap = ncap;
    uk_wh_id_idx8b.used = used; uk_wh_id_idx8b.tomb = 0;
    uk_wh_id_idx8b.built = 1;
    return 1;
}
static int uk_wh_id_ensure8b(void) {
    int ncap = 128;
    if (uk_wh_id_idx8b.built) return 1;
    if (uk_wh_id_idx8b.failed || uk_wh_n < 64) return 0;
    while (ncap < uk_wh_n * 2) ncap *= 2;
    if (!uk_wh_id_rehash8b(ncap)) {
        uk_wh_id_idx8b.failed = 1; return 0;
    }
    return 1;
}
static void uk_wh_id_insert8b(int i) {
    int pos, mask, first_tomb = -1;
    if (!uk_wh_id_idx8b.built || !uk_wh_id_eligible8b(i)) return;
    if ((uk_wh_id_idx8b.used + uk_wh_id_idx8b.tomb + 1) * 2 >
            uk_wh_id_idx8b.cap) {
        if (!uk_wh_id_rehash8b(uk_wh_id_idx8b.cap * 2)) {
            free(uk_wh_id_idx8b.slots); uk_wh_id_idx8b.slots = NULL;
            uk_wh_id_idx8b.cap = 0; uk_wh_id_idx8b.built = 0;
            uk_wh_id_idx8b.failed = 1;
        }
        return; /* 重哈希已含本条目 (采样后入表) */
    }
    mask = uk_wh_id_idx8b.cap - 1;
    pos = (int)(uk_wh_id_hash8b(uk_wh_lower_dev[i],
                uk_wh_lower_ino[i]) & (uint32_t)mask);
    while (uk_wh_id_idx8b.slots[pos]) {
        if (uk_wh_id_idx8b.slots[pos] == i + 1) return;
        if (uk_wh_id_idx8b.slots[pos] < 0 && first_tomb < 0)
            first_tomb = pos;
        pos = (pos + 1) & mask;
    }
    if (first_tomb >= 0) { pos = first_tomb; uk_wh_id_idx8b.tomb--; }
    uk_wh_id_idx8b.slots[pos] = i + 1; uk_wh_id_idx8b.used++;
}
static void uk_wh_id_remove8b(int i) {
    int pos, mask;
    if (!uk_wh_id_idx8b.built || !uk_wh_id_eligible8b(i)) return;
    mask = uk_wh_id_idx8b.cap - 1;
    pos = (int)(uk_wh_id_hash8b(uk_wh_lower_dev[i],
                uk_wh_lower_ino[i]) & (uint32_t)mask);
    while (uk_wh_id_idx8b.slots[pos]) {
        if (uk_wh_id_idx8b.slots[pos] == i + 1) {
            uk_wh_id_idx8b.slots[pos] = -1;
            uk_wh_id_idx8b.used--; uk_wh_id_idx8b.tomb++;
            return;
        }
        pos = (pos + 1) & mask;
    }
}
static void uk_wh_id_move8b(int last, int i) {
    int pos, mask;
    if (!uk_wh_id_idx8b.built || !uk_wh_id_eligible8b(last)) return;
    mask = uk_wh_id_idx8b.cap - 1;
    pos = (int)(uk_wh_id_hash8b(uk_wh_lower_dev[last],
                uk_wh_lower_ino[last]) & (uint32_t)mask);
    while (uk_wh_id_idx8b.slots[pos]) {
        if (uk_wh_id_idx8b.slots[pos] == last + 1) {
            uk_wh_id_idx8b.slots[pos] = i + 1; return;
        }
        pos = (pos + 1) & mask;
    }
}
static int uk_wh_id_next8b(uint64_t dev, uint64_t ino, int *state) {
    int mask = uk_wh_id_idx8b.cap - 1, pos;
    if (*state < 0)
        pos = (int)(uk_wh_id_hash8b(dev, ino) & (uint32_t)mask);
    else
        pos = (*state + 1) & mask;
    while (uk_wh_id_idx8b.slots[pos]) {
        int32_t v = uk_wh_id_idx8b.slots[pos];
        if (v > 0) { *state = pos; return v - 1; }
        pos = (pos + 1) & mask;
    }
    *state = pos;
    return -1;
}
/* rootfs-boot phase66: memfs 路径下层 lstat 身份采样
 * (同 uk_persist_lower_exists 的 mpath->guest 还原口径;
 * pivot 旧根 guest_base 直查面未入, 登记边界)。 */
static void uk_wh_sample_lower(uk_kernel *k, int i) {
    char guest[UK_PATH_CAP], host[1024];
    uk_proc *p;
    size_t rl;
    struct stat st;
    if (!k || i < 0 || i >= uk_wh_n || uk_wh_lower_ino[i] ||
        uk_wh_paths[i][0] == '\001')
        return;
    p = uk_cur_proc(k);
    rl = strlen(p->root_prefix);
    if (rl > 1 && !strncmp(uk_wh_paths[i], p->root_prefix, rl) &&
        uk_wh_paths[i][rl] == '/')
        snprintf(guest, sizeof(guest), "%s", uk_wh_paths[i] + rl);
    else
        snprintf(guest, sizeof(guest), "%s", uk_wh_paths[i]);
    if (uk_host_resolve(k, guest, host, sizeof(host), 0) == 0 &&
        lstat(host, &st) == 0) {
        uk_wh_lower_dev[i] = (uint64_t)st.st_dev;
        uk_wh_lower_ino[i] = (uint64_t)st.st_ino;
        uk_wh_lower_mode[i] = (uint32_t)st.st_mode;
        uk_wh_id_insert8b(i); /* inode-p0 phase8B 采样入索引 */
    }
}
static int uk_wh_index(const char *mpath) {
    int i;
    /* inode-p0 phase5B: 精确名查询走 phase4B 索引。
     * 非 shadow 形键即原路径, 探槽候选回表 strcmp 复核
     * (shadow 条目有效键同名时原形不等跳过, 真条目同
     * 探链必达); shadow 原形 (首字节 \001) 不入索引,
     * 线性扫只比 shadow 条目。索引未建/失败回落线性,
     * 正确性不依赖索引。uk_wh_add/uk_wh_remove/装入面
     * 全经本函数, 万级 whiteout 下 add 去重与 remove
     * 定位由 O(n) 降 O(1) 期望。 */
    if (mpath[0] != '\001' &&
        uk_idx_ensure4b(&uk_wh_idx4b, 0, uk_wh_n)) {
        int state = -1, cand;
        while ((cand = uk_idx_next4b(&uk_wh_idx4b, mpath,
                                     strlen(mpath), &state)) >= 0)
            if (cand < uk_wh_n &&
                !strcmp(uk_wh_paths[cand], mpath))
                return cand;
        return -1;
    }
    for (i = 0; i < uk_wh_n; i++)
        if (!strcmp(uk_wh_paths[i], mpath)) return i;
    return -1;
}
static void uk_wh_add(uk_kernel *k, const char *mpath) {
    if (uk_wh_index(mpath) >= 0) return;
    if (uk_wh_n >= uk_wh_cap && !uk_wh_grow2b()) {
        /* inode-p0 phase2B: 扩容失败/触上限才拒记 */
        fprintf(stderr, "ukernel: persist whiteout table full, %s "
                        "not recorded (loud)\n", mpath);
        uk_persist_errors++;
        return;
    }
    snprintf(uk_wh_paths[uk_wh_n], UK_PERSIST_MAXPATH, "%s", mpath);
    if (k) uk_mnt_stamp(k, mpath, &uk_wh_mnt_id[uk_wh_n],
                        &uk_wh_below_id[uk_wh_n]);
    else uk_wh_mnt_id[uk_wh_n] = uk_wh_below_id[uk_wh_n] = 0;
    uk_wh_lower_dev[uk_wh_n] = uk_wh_lower_ino[uk_wh_n] = 0;
    uk_wh_lower_mode[uk_wh_n] = 0;
    uk_wh_n++;
    uk_idx_insert4b(&uk_wh_idx4b, 0, uk_wh_n, uk_wh_n - 1); /* phase4B */
    uk_wh_sample_lower(k, uk_wh_n - 1); /* phase66 */
}
static void uk_wh_remove(const char *mpath) {
    int i = uk_wh_index(mpath);
    if (i < 0) return;
    if (uk_wh_idx4b.built) { /* phase4B: 删槽 + 末条目移位改槽 */
        int last = uk_wh_n - 1, state, cand;
        const char *key = uk_wh_eff_key4b(i);
        if (key) {
            state = -1;
            while ((cand = uk_idx_next4b(&uk_wh_idx4b, key,
                                         strlen(key), &state)) >= 0)
                if (cand == i) {
                    uk_wh_idx4b.slots[state] = -1;
                    uk_wh_idx4b.used--; uk_wh_idx4b.tomb++;
                    break;
                }
        }
        if (last != i && (key = uk_wh_eff_key4b(last)) != NULL) {
            state = -1;
            while ((cand = uk_idx_next4b(&uk_wh_idx4b, key,
                                         strlen(key), &state)) >= 0)
                if (cand == last) { uk_wh_idx4b.slots[state] = i + 1; break; }
        }
    }
    uk_wh_id_remove8b(i); /* inode-p0 phase8B 删槽 */
    if (uk_wh_n - 1 != i)
        uk_wh_id_move8b(uk_wh_n - 1, i); /* phase8B 末条目改槽 */
    uk_wh_n--;
    if (i != uk_wh_n) {
        memcpy(uk_wh_paths[i], uk_wh_paths[uk_wh_n], UK_PERSIST_MAXPATH);
        uk_wh_mnt_id[i] = uk_wh_mnt_id[uk_wh_n];
        uk_wh_below_id[i] = uk_wh_below_id[uk_wh_n];
        uk_wh_lower_dev[i] = uk_wh_lower_dev[uk_wh_n]; /* phase66 */
        uk_wh_lower_ino[i] = uk_wh_lower_ino[uk_wh_n];
        uk_wh_lower_mode[i] = uk_wh_lower_mode[uk_wh_n];
    }
}
/* guest 路径是否被 whiteout 遮蔽 (含祖先目录 whiteout)。
 * lk28: 只认当前 ns 视图内盖章 whiteout; shadow 改名隐藏
 * 者在隐藏挂载不 live 的 ns 按原路径认 (父 ns 下层遮蔽
 * 不因子的私有挂载失效), live 的 ns 不认。 */
/* phase4B: 单条 whiteout 可见性 (shadow live + 盖章),
 * 线性/索引双面单源。坏 shadow 形回 NULL。 */
static const char *uk_wh_entry_visible4b(uk_kernel *k, int i) {
    const char *wp = uk_wh_paths[i];
    if (wp[0] == '\001') {
        const char *p = wp + 1;
        uint32_t gen = 0; int j, live = 0, found = 0;
        if (strncmp(p, "ukshadow", 8)) return NULL;
        p += 8;
        if (!*p || *p < '0' || *p > '9') return NULL;
        while (*p >= '0' && *p <= '9')
            gen = gen * 10 + (uint32_t)(*p++ - '0');
        if (*p != '/') return NULL;
        for (j = 0; j < UK_NMOUNT; j++)
            if (k->mounts[j].used && !k->mounts[j].mnt_hidden &&
                k->mounts[j].shadow_gen == gen) {
                found = 1;
                if (uk_mount_live(k, &k->mounts[j])) live = 1;
            }
        if (!found || live) return NULL;
        wp = p;
    }
    if (!uk_mnt_stamp_visible(k, wp, uk_wh_mnt_id[i],
                              uk_wh_below_id[i]))
        return NULL;
    return wp;
}
static int uk_persist_whiteouted(uk_kernel *k, const char *guest) {
    char mpath[UK_PATH_CAP];
    int i;
    uk_memfs_path(k, guest, mpath, sizeof(mpath));
    if (uk_idx_ensure4b(&uk_wh_idx4b, 0, uk_wh_n)) {
        /* phase4B 索引面: 祖先前缀逐个探槽, 候选复核 */
        size_t len = strlen(mpath);
        for (;;) {
            int state = -1, cand;
            while ((cand = uk_idx_next4b(&uk_wh_idx4b, mpath, len,
                                         &state)) >= 0) {
                const char *wp;
                if (cand >= uk_wh_n) continue;
                wp = uk_wh_eff_key4b(cand);
                if (!wp || strlen(wp) != len ||
                    strncmp(wp, mpath, len))
                    continue;
                if (uk_wh_entry_visible4b(k, cand)) return 1;
            }
            if (len <= 1) break;
            while (len > 1 && mpath[len - 1] != '/') len--;
            len--; /* 去尾段含其前 '/' ; 根前缀不查 (len 归 0 止) */
            if (!len) break;
        }
        return 0;
    }
    for (i = 0; i < uk_wh_n; i++) {
        const char *wp = uk_wh_entry_visible4b(k, i);
        size_t len;
        if (!wp) continue;
        len = strlen(wp);
        if (!strcmp(mpath, wp) ||
            (!strncmp(mpath, wp, len) && mpath[len] == '/'))
            return 1;
    }
    return 0;
}
/* rootfs-boot phase66: 销毁账本落盘 (整表原子重写)。 */
static void uk_destroyed_save(void) {
    char host[1024], *buf;
    size_t cap = 256 + (size_t)uk_destroyed_n *
                 (UK_PERSIST_MAXPATH + 64), len = 0;
    int i;
    if (!uk_persist_active()) return;
    buf = malloc(cap);
    if (!buf) { uk_persist_errors++; return; }
    for (i = 0; i < uk_destroyed_n; i++)
        len += (size_t)snprintf(
            buf + len, cap - len, "%llu %llu %u %s\n",
            (unsigned long long)uk_destroyed_dev[i],
            (unsigned long long)uk_destroyed_ino[i],
            uk_destroyed_mode[i], uk_destroyed_paths[i]);
    if (snprintf(host, sizeof(host), "%s/.uk-destroyed66",
                 uk_persist_dir) >= (int)sizeof(host) ||
        uk_persist_write_atomic(host, (const uint8_t *)buf,
                                len, 0600)) {
        uk_persist_errors++;
        fprintf(stderr, "ukernel: persist destroyed ledger "
                        "failed (loud)\n");
    }
    free(buf);
}
/* inode-p0 phase6B: 销毁账本只增不删 (add 去重后追加、
 * 无条目移除面, 会话复位/工厂重置另清文件), 旧面每 add
 * 整表原子重写: 批量删下层硬链名 (dpkg 移除/升级数千名)
 * 落盘 O(n^2) 字节。现单行 O_APPEND 追加 O(1): 尾部残行
 * (崩溃半写) 先补换行隔离, 残行装入面坏行跳过同旧口径,
 * 新行不被残行吞; 权限收紧 0600 同整表重写面。追加任一
 * 步失败回落整表原子重写 (内存账完整, 不丢账), 重写再
 * 失败由 uk_destroyed_save 响亮计数。单实例模型同既有
 * 全局账口径。只放行。 */
static void uk_destroyed_save_append6b(int i) {
    char host[1024], line[UK_PERSIST_MAXPATH + 96];
    int fd, len, off = 0;
    struct stat st;
    if (!uk_persist_active()) return;
    len = snprintf(line, sizeof(line), "%llu %llu %u %s\n",
                   (unsigned long long)uk_destroyed_dev[i],
                   (unsigned long long)uk_destroyed_ino[i],
                   uk_destroyed_mode[i], uk_destroyed_paths[i]);
    if (len < 0 || len >= (int)sizeof(line) ||
        snprintf(host, sizeof(host), "%s/.uk-destroyed66",
                 uk_persist_dir) >= (int)sizeof(host)) {
        uk_destroyed_save();
        return;
    }
    fd = open(host, O_RDWR | O_CREAT | O_APPEND, 0600);
    if (fd < 0) { uk_destroyed_save(); return; }
    (void)fchmod(fd, 0600);
    if (fstat(fd, &st) == 0 && st.st_size > 0) {
        char last = '\n';
        if (pread(fd, &last, 1, st.st_size - 1) == 1 &&
            last != '\n' && write(fd, "\n", 1) != 1) {
            close(fd); uk_destroyed_save(); return;
        }
    }
    while (off < len) {
        ssize_t w = write(fd, line + off, (size_t)(len - off));
        if (w <= 0) { close(fd); uk_destroyed_save(); return; }
        off += (int)w;
    }
    if (fdatasync(fd) != 0) { close(fd); uk_destroyed_save(); return; }
    close(fd);
}
static void uk_destroyed_add(uk_kernel *k, const char *mpath,
                             uint64_t dev, uint64_t ino,
                             uint32_t mode) {
    int i;
    if (uk_idx_ensure4b(&uk_destroyed_idx4b, 1, uk_destroyed_n)) {
        int state = -1, cand; /* phase4B 索引去重面 */
        while ((cand = uk_idx_next4b(&uk_destroyed_idx4b, mpath,
                                     strlen(mpath), &state)) >= 0)
            if (cand < uk_destroyed_n &&
                !strcmp(uk_destroyed_paths[cand], mpath) &&
                uk_destroyed_dev[cand] == dev &&
                uk_destroyed_ino[cand] == ino)
                return; /* 同名同身份只记一次防双扣 */
    } else
    for (i = 0; i < uk_destroyed_n; i++)
        if (!strcmp(uk_destroyed_paths[i], mpath) &&
            uk_destroyed_dev[i] == dev &&
            uk_destroyed_ino[i] == ino)
            return; /* 同名同身份只记一次防双扣 */
    if (uk_destroyed_n >= uk_destroyed_cap &&
        !uk_destroyed_grow2()) { /* inode-p0 phase2 */
        fprintf(stderr, "ukernel: destroyed ledger full, %s "
                        "not recorded (loud)\n", mpath);
        uk_persist_errors++;
        return;
    }
    i = uk_destroyed_n++;
    snprintf(uk_destroyed_paths[i], UK_PERSIST_MAXPATH, "%s", mpath);
    uk_destroyed_dev[i] = dev;
    uk_destroyed_ino[i] = ino;
    uk_destroyed_mode[i] = mode;
    if (k) uk_mnt_stamp(k, mpath, &uk_destroyed_mnt_id[i],
                        &uk_destroyed_below_id[i]);
    else uk_destroyed_mnt_id[i] = uk_destroyed_below_id[i] = 0;
    uk_idx_insert4b(&uk_destroyed_idx4b, 1, uk_destroyed_n, i); /* phase4B */
    uk_destroyed_save_append6b(i); /* inode-p0 phase6B */
}
/* inode-p0 phase7B: destroyed 账本身份索引。nlink 对账
 * 旧面每 stat(nlink>1) 全扫账本逐条比 (dev,ino), dpkg
 * 批量删/升级后账本万级、硬链名 stat 密集时 O(账本)
 * 每查。账本只增不删 (add/装入直填, 会话复位整清),
 * 身份 (dev,ino) 入账后不变: 开放寻址哈希按身份收窄
 * 候选, 候选逐个回表复核身份+盖章可见性+类型+同名
 * whiteout 双扣口径全不变; 增量入索引 (indexed 水位,
 * 装入直填面同覆盖), n>=64 才建, 分配失败回落线性扫,
 * 正确性不依赖索引。非候选条目不再触发同名 whiteout
 * 懒采样 (采样顺延至其可见面/候选面, 结果口径不变)。
 * whiteout 段下层身份懒采样未入索引, 维持全扫登记。
 * 只放行。 */
static struct {
    int32_t *slots; int cap; int indexed; int failed;
} uk_destroyed_id_idx7b;
static uint32_t uk_destroyed_id_hash7b(uint64_t dev, uint64_t ino) {
    uint64_t h = dev * 0x9e3779b97f4a7c15ull ^ ino;
    h ^= h >> 29; h *= 0xbf58476d1ce4e5b9ull; h ^= h >> 32;
    return (uint32_t)h;
}
static void uk_destroyed_id_put7b(int32_t *slots, int cap, int i) {
    int mask = cap - 1;
    int pos = (int)(uk_destroyed_id_hash7b(uk_destroyed_dev[i],
                    uk_destroyed_ino[i]) & (uint32_t)mask);
    while (slots[pos]) pos = (pos + 1) & mask;
    slots[pos] = i + 1;
}
static int uk_destroyed_id_ensure7b(void) {
    int n = uk_destroyed_n, i;
    if (uk_destroyed_id_idx7b.failed || n < 64) return 0;
    if (uk_destroyed_id_idx7b.indexed > n) { /* 复位后陈旧 */
        if (uk_destroyed_id_idx7b.slots)
            memset(uk_destroyed_id_idx7b.slots, 0,
                   (size_t)uk_destroyed_id_idx7b.cap * sizeof(int32_t));
        uk_destroyed_id_idx7b.indexed = 0;
    }
    if (uk_destroyed_id_idx7b.cap < n * 2) {
        int ncap = 128;
        int32_t *ns;
        while (ncap < n * 2) ncap *= 2;
        ns = calloc((size_t)ncap, sizeof(int32_t));
        if (!ns) { uk_destroyed_id_idx7b.failed = 1; return 0; }
        for (i = 0; i < n; i++) uk_destroyed_id_put7b(ns, ncap, i);
        free(uk_destroyed_id_idx7b.slots);
        uk_destroyed_id_idx7b.slots = ns;
        uk_destroyed_id_idx7b.cap = ncap;
        uk_destroyed_id_idx7b.indexed = n;
        return 1;
    }
    for (i = uk_destroyed_id_idx7b.indexed; i < n; i++)
        uk_destroyed_id_put7b(uk_destroyed_id_idx7b.slots,
                              uk_destroyed_id_idx7b.cap, i);
    uk_destroyed_id_idx7b.indexed = n;
    return 1;
}
static int uk_destroyed_id_next7b(uint64_t dev, uint64_t ino,
                                  int *state) {
    int mask = uk_destroyed_id_idx7b.cap - 1, pos;
    if (*state < 0)
        pos = (int)(uk_destroyed_id_hash7b(dev, ino) &
                    (uint32_t)mask);
    else
        pos = (*state + 1) & mask;
    while (uk_destroyed_id_idx7b.slots[pos]) {
        *state = pos;
        return uk_destroyed_id_idx7b.slots[pos] - 1;
    }
    *state = pos;
    return -1;
}
/* phase66 账本单条递减判定 (线性/索引双面单源)。 */
static int uk_destroyed_nlink_sub7b(uk_kernel *k,
                                    const struct stat *hs, int i) {
    int j, dup66 = 0;
    if (!uk_mnt_stamp_visible(k, uk_destroyed_paths[i],
                              uk_destroyed_mnt_id[i],
                              uk_destroyed_below_id[i]))
        return 0;
    /* unlink 下层名同入账本又立 whiteout、rename 覆盖
     * 名事后被删同理: 同名同身份 whiteout 已计, 账本
     * 不双扣。inode-p0 phase5B: 同名定位走 uk_wh_index
     * 索引面; 同名条目唯一 (uk_wh_add 去重)。 */
    j = uk_wh_index(uk_destroyed_paths[i]);
    if (j >= 0) {
        uk_wh_sample_lower(k, j);
        if (uk_wh_lower_ino[j] == uk_destroyed_ino[i] &&
            uk_wh_lower_dev[j] == uk_destroyed_dev[i])
            dup66 = 1;
    }
    if (dup66) return 0;
    return uk_destroyed_ino[i] == (uint64_t)hs->st_ino &&
           uk_destroyed_dev[i] == (uint64_t)hs->st_dev &&
           (uk_destroyed_mode[i] & 0170000u) ==
               ((uint32_t)hs->st_mode & 0170000u);
}
/* rootfs-boot phase66: 下层名 stat nlink 对账单源。
 * 无上层组员删下层一名只立 whiteout, 宿主下层 nlink
 * 不变, 余名旧面仍读真值 (phase65 边界)。同下层身份
 * (dev/ino/类型) 的可见 whiteout 逐名递减: 普通文件
 * follow 面认文件身份、链接 lstat 面认链接身份, 删链接
 * 名类型不符不递减目标。余名尚存下限 1。目录面子目录
 * 计数既有恒 2 口径不在此面 (登记)。shadow whiteout
 * 与他 ns 不可见 whiteout 不递减。 */
static uint32_t uk_lower_nlink_face(uk_kernel *k,
                                    const struct stat *hs) {
    uint32_t nl = (uint32_t)hs->st_nlink, sub = 0;
    int i;
    if (nl <= 1 || S_ISDIR(hs->st_mode)) return nl;
    if (uk_wh_id_ensure8b()) { /* inode-p0 phase8B 身份索引 */
        int state = -1, cand;
        while ((cand = uk_wh_id_next8b((uint64_t)hs->st_dev,
                    (uint64_t)hs->st_ino, &state)) >= 0)
            if (uk_wh_id_eligible8b(cand) &&
                uk_wh_lower_ino[cand] == (uint64_t)hs->st_ino &&
                uk_wh_lower_dev[cand] == (uint64_t)hs->st_dev &&
                uk_mnt_stamp_visible(k, uk_wh_paths[cand],
                    uk_wh_mnt_id[cand], uk_wh_below_id[cand]) &&
                (uk_wh_lower_mode[cand] & 0170000u) ==
                    ((uint32_t)hs->st_mode & 0170000u))
                sub++;
        /* 未采样段仍逐条懒采样 (装入面/下层暂缺),
         * 采样成功入索引供下查; 本查直接判定不重扫
         * 候选防双计。 */
        for (i = 0; i < uk_wh_n; i++) {
            const char *wp = uk_wh_paths[i];
            if (wp[0] == '\001' || uk_wh_lower_ino[i]) continue;
            if (!uk_mnt_stamp_visible(k, wp, uk_wh_mnt_id[i],
                                      uk_wh_below_id[i]))
                continue;
            uk_wh_sample_lower(k, i);
            if (uk_wh_lower_ino[i] == (uint64_t)hs->st_ino &&
                uk_wh_lower_dev[i] == (uint64_t)hs->st_dev &&
                (uk_wh_lower_mode[i] & 0170000u) ==
                    ((uint32_t)hs->st_mode & 0170000u))
                sub++;
        }
    } else
    for (i = 0; i < uk_wh_n; i++) {
        const char *wp = uk_wh_paths[i];
        if (wp[0] == '\001') continue;
        if (!uk_mnt_stamp_visible(k, wp, uk_wh_mnt_id[i],
                                  uk_wh_below_id[i]))
            continue;
        uk_wh_sample_lower(k, i); /* 装入面懒采样 */
        if (uk_wh_lower_ino[i] == (uint64_t)hs->st_ino &&
            uk_wh_lower_dev[i] == (uint64_t)hs->st_dev &&
            (uk_wh_lower_mode[i] & 0170000u) ==
                ((uint32_t)hs->st_mode & 0170000u))
            sub++;
    }
    if (uk_destroyed_id_ensure7b()) { /* inode-p0 phase7B */
        int state = -1, cand;
        while ((cand = uk_destroyed_id_next7b(
                    (uint64_t)hs->st_dev, (uint64_t)hs->st_ino,
                    &state)) >= 0)
            if (cand < uk_destroyed_n &&
                uk_destroyed_dev[cand] == (uint64_t)hs->st_dev &&
                uk_destroyed_ino[cand] == (uint64_t)hs->st_ino &&
                uk_destroyed_nlink_sub7b(k, hs, cand))
                sub++;
    } else
    for (i = 0; i < uk_destroyed_n; i++) /* phase66 账本 */
        if (uk_destroyed_nlink_sub7b(k, hs, i)) sub++;
    return nl > sub ? nl - sub : 1;
}

/* ---- 跟踪表 ---- */
/* inode-p0 phase2: 跟踪槽单源分配, 满时倍增。 */
static uk_persist_track *uk_persist_track_alloc2(void) {
    int i, limit = UK_PERSIST_NTRACK_MAX, ncap;
    const char *e;
    uk_persist_track *nt;
    for (i = 0; i < uk_persist_track_cap; i++)
        if (!uk_persist_tracks[i].used) return &uk_persist_tracks[i];
    e = getenv("UK_TRACK_CAP_MAX");
    if (e && *e) {
        char *end = NULL;
        long v = strtol(e, &end, 10);
        if (end == e || v < UK_PERSIST_NTRACK)
            fprintf(stderr, "ukernel: UK_TRACK_CAP_MAX=%s invalid, "
                    "using %d (loud)\n", e, UK_PERSIST_NTRACK_MAX);
        else
            limit = v > UK_PERSIST_NTRACK_MAX
                        ? UK_PERSIST_NTRACK_MAX : (int)v;
    }
    if (uk_persist_track_cap >= limit) {
        fprintf(stderr, "ukernel: persist track table at cap %d "
                "(limit %d), not tracked (loud)\n",
                uk_persist_track_cap, limit);
        return NULL;
    }
    ncap = uk_persist_track_cap ? uk_persist_track_cap * 2
                                 : UK_PERSIST_NTRACK;
    if (ncap > limit) ncap = limit;
    nt = realloc(uk_persist_tracks, (size_t)ncap * sizeof(*nt));
    if (!nt) {
        fprintf(stderr, "ukernel: persist track table grow "
                "%d->%d alloc failed (loud)\n",
                uk_persist_track_cap, ncap);
        return NULL;
    }
    uk_persist_tracks = nt;
    memset(uk_persist_tracks + uk_persist_track_cap, 0,
           (size_t)(ncap - uk_persist_track_cap) * sizeof(*nt));
    fprintf(stderr, "ukernel: persist track table grown %d->%d\n",
            uk_persist_track_cap, ncap);
    i = uk_persist_track_cap;
    uk_persist_track_cap = ncap;
    return &uk_persist_tracks[i];
}
static uk_persist_track *uk_persist_track_find(const char *mpath) {
    uint32_t mask, i, n;
    if (!uk_persist_thash_ready) uk_persist_thash_rebuild();
    if (uk_persist_thash_ready && uk_persist_thash) {
        mask = uk_persist_thash_cap - 1;
        i = uk_persist_path_hash(mpath) & mask;
        for (n = 0; n < uk_persist_thash_cap; n++, i = (i + 1) & mask) {
            int32_t v = uk_persist_thash[i];
            if (v == -1) return NULL;
            if (v >= 0 && (uint32_t)v < (uint32_t)uk_persist_track_cap &&
                uk_persist_tracks[v].used &&
                !strcmp(uk_persist_tracks[v].path, mpath))
                return &uk_persist_tracks[v];
        }
        return NULL;
    }
    for (i = 0; i < (uint32_t)uk_persist_track_cap; i++)
        if (uk_persist_tracks[i].used &&
            !strcmp(uk_persist_tracks[i].path, mpath))
            return &uk_persist_tracks[i];
    return NULL;
}
/* phase-X (Seltran): 新跟踪条目单源分配 (ensure + 扩容重建 + 路径/索引) */
static uk_persist_track *uk_persist_track_new(const char *mpath) {
    int oldcap = uk_persist_track_cap;
    uk_persist_track *t;
    if (uk_persist_tables_ensure() != 0) return NULL;
    t = uk_persist_track_alloc2();
    if (!t) return NULL;
    if (uk_persist_track_cap != oldcap || !uk_persist_thash_ready)
        uk_persist_thash_rebuild();
    memset(t, 0, sizeof(*t));
    t->used = 1;
    snprintf(t->path, sizeof(t->path), "%s", mpath);
    uk_persist_thash_put((int32_t)(t - uk_persist_tracks));
    return t;
}
static void uk_persist_track_drop(const char *mpath) {
    uk_persist_track *t = uk_persist_track_find(mpath);
    if (t) {
        if (uk_persist_used >= t->len) uk_persist_used -= t->len;
        else uk_persist_used = 0;
        uk_persist_thash_del((int32_t)(t - uk_persist_tracks));
        t->used = 0;
    }
}

/* debian13 phase2: /etc 合成面 (uk_netview.inc, 本文件后 include)
 * 在 guest 视图真实存在, 删除须立 whiteout 不复活; 前置声明。 */
static int uk_netview_etc_synth(uk_kernel *k, const char *guest);
/* debian13 phase6: 合成面 copy-up 物化用生成内容/元数据单源 */
static int uk_netview_gen(uk_kernel *k, const char *guest,
                          char *out, size_t cap);
static int uk_netview_synth_meta(uk_kernel *k, const char *guest,
                                 uint32_t *mode, uint32_t *uid,
                                 uint32_t *gid);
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
    /* debian13 phase2: 合成 /etc 面算下层存在 (删立 whiteout) */
    if (uk_netview_etc_synth(k, guest)) return 1;
    /* debian13 phase6: 合成父目录 /var/lib/dbus 同算下层
     * 存在 (rename 旧名立 whiteout 不复活、删 machine-id
     * 后 rmdir 可收尾); 目录自身已 whiteout 时不算。 */
    if (!strcmp(guest, "/var/lib/dbus") &&
        !uk_persist_whiteouted(k, guest) &&
        (uk_netview_etc_synth(k, "/var/lib/dbus/machine-id") ||
         uk_persist_whiteouted(k, "/var/lib/dbus/machine-id")))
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

/* glibc/gcc 真兼容第三轮: memfs 路径对应的下层是否为目录。
 * terminal rootfs 模式 /tmp、/root 等目录只在宿主下层、
 * memfs 无条目无子项时, ukx_path_is_dir 误判非目录,
 * inotify 目录 watch 退化文件 watch、CREATE 永不投递
 * (探针实测)。同 lower_exists 的 mpath->guest 还原口径,
 * 宿主 lstat 判 S_ISDIR (链接跟随同真内核 watch 目标)。 */
/* v48: rmdir 空判必须看合并视图 (下层未白化子项). 旧面只看 memfs 条目:
 * dpkg purge 对包 .list 里祖先目录 (/usr, /usr/bin, /usr/share/doc...)
 * 逐个 rmdir, memfs 无子项即误判为空并立 whiteout -> 整个 /usr 被遮
 * (dpkg 自毁 -> apt 报 Could not exec dpkg!, dpkg -V 大批缺失).
 * 返回 1=下层目录还有未被白化的子项。 */
static int uk_persist_lower_dir_nonempty(uk_kernel *k, const char *mpath) {
    char guest[UK_PATH_CAP], host[1024], cp[UK_PATH_CAP + 256];
    uk_proc *p = uk_cur_proc(k);
    size_t rl = strlen(p->root_prefix);
    struct stat st;
    DIR *d; struct dirent *de;
    if (rl > 1 && !strncmp(mpath, p->root_prefix, rl) && mpath[rl] == '/')
        snprintf(guest, sizeof(guest), "%s", mpath + rl);
    else
        snprintf(guest, sizeof(guest), "%s", mpath);
    if (uk_host_resolve(k, guest, host, sizeof(host), 0) != 0) return 0;
    if (lstat(host, &st) != 0 || !S_ISDIR(st.st_mode)) return 0;
    d = opendir(host);
    if (!d) return 0;
    while ((de = readdir(d)) != NULL) {
        if (!strcmp(de->d_name, ".") || !strcmp(de->d_name, "..")) continue;
        if (snprintf(cp, sizeof(cp), "%s/%s", mpath, de->d_name) >=
            (int)sizeof(cp)) { closedir(d); return 1; }
        if (uk_file_find(k, cp) < 0 && !uk_persist_whiteouted(k, cp)) {
            closedir(d);
            return 1;
        }
    }
    closedir(d);
    return 0;
}

static int uk_persist_lower_is_dir(uk_kernel *k, const char *mpath) {
    char guest[UK_PATH_CAP], host[512];
    uk_proc *p = uk_cur_proc(k);
    size_t rl = strlen(p->root_prefix);
    struct stat st;
    if (rl > 1 && !strncmp(mpath, p->root_prefix, rl) && mpath[rl] == '/')
        snprintf(guest, sizeof(guest), "%s", mpath + rl);
    else
        snprintf(guest, sizeof(guest), "%s", mpath);
    if (uk_host_resolve(k, guest, host, sizeof(host), 1) == 0 &&
        stat(host, &st) == 0)
        return S_ISDIR(st.st_mode);
    return 0;
}

/* RW-DELETE-RETENTION phase1: opaque 目录销账。删/rename 走
 * 下层目录后同名重建 (mkdir/rename 入/文件占位) 时, 只清
 * 目录自身 whiteout 会让旧下层子项整树复活 (实测 rename
 * /opt2/pkg->pkg2 后 mkdir /opt2/pkg, top.txt 可读)。
 * 重建点调用本函数: 枚举下层子项逐项立 whiteout (会话表
 * + persist 标记文件, 重启不复活), 已有上层/memfs 条目
 * 不遮 (rename 入的上层子项照常), 再清目录自身 whiteout。
 * copy-up 目录 (无 whiteout) 不调用, 合并视图不变。 */
static void uk_persist_opaque_walk(uk_kernel *k, const char *mpath,
                                   const char *hostdir, int depth) {
    DIR *d;
    struct dirent *de;
    if (depth > 32) {
        uk_persist_errors++;
        fprintf(stderr, "ukernel: opaque walk too deep at %s "
                        "(loud)\n", mpath);
        return;
    }
    d = opendir(hostdir);
    if (!d) return;
    while ((de = readdir(d)) != NULL) {
        char gn[256], child[UK_PATH_CAP], chost[1024];
        struct stat st;
        if (!strcmp(de->d_name, ".") || !strcmp(de->d_name, ".."))
            continue;
        uk_name_decode_comp(de->d_name, gn, sizeof(gn));
        if (snprintf(child, sizeof(child), "%s/%s", mpath, gn) >=
                (int)sizeof(child) ||
            snprintf(chost, sizeof(chost), "%s/%s", hostdir,
                     de->d_name) >= (int)sizeof(chost)) {
            uk_persist_errors++;
            fprintf(stderr, "ukernel: opaque child path too long "
                            "under %s (loud)\n", mpath);
            continue;
        }
        if (uk_file_find(k, child) < 0 &&
            uk_wh_index(child) < 0) {
            uk_wh_add(k, child);
            if (uk_persist_active()) {
                char wh[1024];
                if (!uk_persist_host(wh, sizeof(wh), "whiteout",
                                     child, ".ukwh") &&
                    uk_persist_parent_ok(wh))
                    (void)uk_persist_write_atomic(
                        wh, (const uint8_t *)"", 0, 0600);
            }
        }
        if (lstat(chost, &st) == 0 && S_ISDIR(st.st_mode))
            uk_persist_opaque_walk(k, child, chost, depth + 1);
    }
    closedir(d);
}
static void uk_persist_opaque_dir(uk_kernel *k, const char *mpath) {
    char guest[UK_PATH_CAP], host[512];
    uk_proc *p;
    size_t rl;
    struct stat st;
    if (uk_wh_index(mpath) < 0) return; /* 非重建面不 opaque */
    p = uk_cur_proc(k);
    rl = strlen(p->root_prefix);
    if (rl > 1 && !strncmp(mpath, p->root_prefix, rl) &&
        mpath[rl] == '/')
        snprintf(guest, sizeof(guest), "%s", mpath + rl);
    else
        snprintf(guest, sizeof(guest), "%s", mpath);
    if (uk_host_resolve(k, guest, host, sizeof(host), 0) == 0 &&
        lstat(host, &st) == 0 && S_ISDIR(st.st_mode))
        uk_persist_opaque_walk(k, mpath, host, 0);
    uk_wh_remove(mpath);
    if (uk_persist_active()) {
        char wh[1024];
        if (!uk_persist_host(wh, sizeof(wh), "whiteout", mpath,
                             ".ukwh") &&
            uk_persist_parent_ok(wh)) {
            unlink(wh);
            /* pip-temp round3: whiteout 空祖先剪枝 */
            uk_persist_prune_parents3(wh, "whiteout");
            uk_persist_fsync_dir_of(wh);
        }
    }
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

/* rootfs-boot phase32: 通用 xattr 随 meta 落盘/读回钩子
 * (uk_sys_extra.inc 实现, xattr 表在该文件)。dump 回
 * malloc 的 "xattr <hex名> <hex值>\n" 行集 (无条目回
 * NULL/0); load 校验 hex 后入表 (畸形丢弃不伪造);
 * fp 为该路径 xattr 指纹供跟踪表未变跳过判定。 */
static char *ukx_xattr_persist_dump(uk_kernel *k, const char *mpath,
                                    size_t *outlen);
static void ukx_xattr_persist_load(uk_kernel *k, const char *mpath,
                                   const char *hexname,
                                   const char *hexval);
static uint64_t ukx_xattr_persist_fp(uk_kernel *k, const char *mpath);
static void ukx_xattr_unlink(uk_kernel *k, const char *mpath);

/* 元数据旁路写: mode/uid/gid/mtime/label 一行文本, 原子落盘。
 * label = guest 策略标签 side-metadata (whiteout 删除 meta 即清标,
 * rename 迁移 meta 后按新路径重推导, 见 uk_persist_rename)。 */
static int uk_persist_write_meta(uk_kernel *k, uk_file *f) {
    char host[1024], text[512];
    int n;
    if (uk_persist_host(host, sizeof(host), "meta", f->path, ".ukmeta"))
        return -1;
    /* phase73 机制线清单 3: sehash 随 meta 落盘 (restorecon -D
     * 目录摘要重启保留; 旧 meta 无 sehash 读回为空不伪造)。
     * rootfs-boot phase33: linkgrp 仅 nlink>=2 时附首行,
     * 单员不写 (单员 link_grp=创建 gen, 跨会话同 gen 的
     * 无关单员若落盘会被误合并成组); 组员同值, 装载后
     * 统一计数定 nlink, ino 跨重启稳定。旧读回忽略未知
     * 字段兼容。
     * rootfs-boot phase34: 首行附 ctime (inode 变更时刻,
     * setxattr/chmod 只动 ctime 不动 mtime, 组内对账选
     * 胜者与 stat ctime 跨重启同源) 与 fhash (内容哈希,
     * 装载时与上层内容比对: 不符 = 内容已原子落盘而
     * meta 未及写的在途写)。旧读回忽略未知字段兼容,
     * 旧 meta 无此二字段对账回退 mtime/路径序。
     * rootfs-boot phase35: 首行附 atime (utimensat 显式设/
     * relatime 读更新跨重启保留; 旧 meta 无字段装载时刻
     * 起算不伪造)。 */
    { char linkbuf[64] = "";
      char lowerbuf[64] = "";
      if (f->link_grp && (f->nlink >= 2 ||
          /* intercept phase160: gen 段组号 (copy-up 物化
           * 身份, link_grp=gen ino-0x10000 在
           * [0x40000000,0x80000000)) 单员也落盘。旧面
           * 单员不写, rename/写打开 copy-up 后重启 ino
           * 换号与原 gen ino 分叉; gen 段为路径确定性
           * 身份非创建 gen, 跨会话同值即同文件不误合并。
           * 只放行, 写/读/删保留。 */
          (f->link_grp >= 0x40000000u &&
           f->link_grp < 0x80000000u)))
          /* guest phase63: nlink 真值随 meta 落盘 (下层硬链
           * 未全入组时真值>上层组员数, 装载 finalize 定版;
           * 旧读回忽略未知字段兼容)。 */
          snprintf(linkbuf, sizeof(linkbuf),
                   " linkgrp=%u nlink=%u",
                   f->link_grp, f->nlink);
      /* guest phase59: copy-up 下层身份随 meta 落盘
       * (重启后 lease 身份对账同源; 新建文件 lower=0
       * 不写, 旧读回忽略未知字段兼容)。 */
      if (f->lower_ino)
          snprintf(lowerbuf, sizeof(lowerbuf), " lower=%llu:%llu",
                   (unsigned long long)f->lower_dev,
                   (unsigned long long)f->lower_ino);
      n = snprintf(text, sizeof(text),
                 "mode=%o uid=%u gid=%u mtime=%lld.%09lld label=%s%s%s"
                 " rdev=%u%s ctime=%lld.%09lld fhash=%016llx"
                 " atime=%lld.%09lld%s\n",
                 f->mode, f->uid, f->gid,
                 (long long)f->mtime_s, (long long)f->mtime_ns,
                 uk_persist_guest_label(k, f),
                 f->sehash[0] ? " sehash=" : "",
                 f->sehash[0] ? f->sehash : "",
                 f->rdev, linkbuf,
                 (long long)f->ctime_s, (long long)f->ctime_ns,
                 (unsigned long long)uk_persist_hash(
                     f->data,
                     (f->mode & 0170000u) == 0040000u ? 0 : f->len),
                 (long long)f->atime_s, (long long)f->atime_ns,
                 lowerbuf);
    } /* phase74: 节点 dev_t 随 meta 落盘 */
    /* phase32: 通用 xattr 行集附 meta 首行之后 (rename/
     * delete/migrate 随 meta 自动迁移清除, 无独立旁路);
     * 旧读回只读首行兼容, 新读回逐行入表。 */
    { size_t xl = 0; char *xd = ukx_xattr_persist_dump(k, f->path, &xl);
      int rc;
      if (!xd) return uk_persist_write_atomic(
                         host, (const uint8_t *)text, (size_t)n, 0600);
      { char *all = (char *)xmalloc((size_t)n + xl);
        memcpy(all, text, (size_t)n);
        memcpy(all + n, xd, xl);
        rc = uk_persist_write_atomic(host, (const uint8_t *)all,
                                     (size_t)n + xl, 0600);
        free(all); }
      free(xd);
      return rc; }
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
static int32_t uk_overlay_copyup_body(uk_kernel *k, const char *guest,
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
    size_t pcap;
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
                            nlower >= UK_NFILE_MAX)
                            /* phase69: 超上限命中计 (inode-p0
                             * phase1: 命中表动态倍增, copy-up
                             * 时文件表扩容, 不再卡当前容量)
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
    /* inode-p0 phase1: plan 数组按当前容量+下层命中数 */
    paths = (const char **)xmalloc(sizeof(*paths) *
                                   (UK_NFILE + nlower + 1));
    cur = (const char **)xmalloc(sizeof(*cur) *
                                 (UK_NFILE + nlower + 1));
    out = (const char **)xmalloc(sizeof(*out) *
                                 (UK_NFILE + nlower + 1));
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
        for (j = 0; j < nlower && n < UK_NFILE + nlower; j++) { /* inode-p0 phase1 */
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
static int uk_persist_sync_idx2_body(uk_kernel *k, int32_t fi, int force) {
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
            t->atime_s == f->atime_s && t->atime_ns == f->atime_ns &&
            !strcmp(t->label, uk_persist_guest_label(k, f)) &&
            t->xfp == ukx_xattr_persist_fp(k, f->path) &&
            t->nlink == f->nlink && t->link_grp == f->link_grp &&
            t->lower_dev == f->lower_dev &&
            t->lower_ino == f->lower_ino &&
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
                uk_persist_prune_parents3(wh, "whiteout");
                uk_persist_fsync_dir_of(wh);
            }
        }
        if (!t) {
            t = uk_persist_track_new(f->path);
            if (!t) return 0; /* 跟踪表满: 已落盘 */
        }
        if (uk_persist_used >= t->len) uk_persist_used -= t->len;
        t->hash = 0; t->mode = f->mode; t->uid = f->uid;
        t->gid = f->gid; t->rdev = f->rdev; t->len = 0;
        t->mtime_s = f->mtime_s; t->mtime_ns = f->mtime_ns;
        t->atime_s = f->atime_s; t->atime_ns = f->atime_ns;
        snprintf(t->label, sizeof(t->label), "%s",
                 uk_persist_guest_label(k, f));
        t->xfp = ukx_xattr_persist_fp(k, f->path); /* phase32 */
        t->nlink = f->nlink; t->link_grp = f->link_grp; /* phase33 */
        t->lower_dev = f->lower_dev; t->lower_ino = f->lower_ino; /* guest phase59 */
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
        !strcmp(t->label, uk_persist_guest_label(k, f)) &&
        t->xfp == ukx_xattr_persist_fp(k, f->path) &&
        t->nlink == f->nlink && t->link_grp == f->link_grp &&
        t->lower_dev == f->lower_dev &&
        t->lower_ino == f->lower_ino) {
        if (t->atime_s == f->atime_s && t->atime_ns == f->atime_ns)
            return 0; /* 未变 (含标签/xattr/组/atime), 不重复落盘 */
        /* phase35: 仅 atime 变 (relatime 读/utimens OMIT 面):
         * 只原子写 meta 不重写上层内容, 同真 fs inode 更新;
         * whiteout 同名存在时走全量面清除标记不走此捷径。 */
        if (uk_wh_index(f->path) < 0) {
            if (uk_persist_write_meta(k, f)) goto ioerr;
            t->atime_s = f->atime_s; t->atime_ns = f->atime_ns;
            uk_persist_writes++;
            return 0;
        }
    }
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
    /* RW-DELETE phase1: 文件/目录占位已删下层目录名时
     * opaque 子项再清自身 whiteout (下层非目录只清)。 */
    uk_persist_opaque_dir(k, f->path);
    /* 上层条目存在即清除同名 whiteout (文件与标记互斥) */
    if (uk_wh_index(f->path) >= 0) {
        char wh[1024];
        uk_wh_remove(f->path);
        if (!uk_persist_host(wh, sizeof(wh), "whiteout", f->path,
                             ".ukwh") &&
            uk_persist_parent_ok(wh)) {
            unlink(wh);
            /* pip-temp round3: whiteout 空祖先剪枝 */
            uk_persist_prune_parents3(wh, "whiteout");
            uk_persist_fsync_dir_of(wh);
        }
    }
    if (!t) {
        t = uk_persist_track_new(f->path);
        if (!t) return 0; /* 跟踪表满: 已落盘, 只是下次重写 */
    }
    if (uk_persist_used >= t->len) uk_persist_used -= t->len;
    uk_persist_used += f->len;
    t->hash = hash; t->mode = f->mode; t->uid = f->uid; t->gid = f->gid;
    t->rdev = f->rdev;
    { struct timespec ts_; clock_gettime(CLOCK_MONOTONIC, &ts_);
      t->last_ms = (int64_t)ts_.tv_sec * 1000 + ts_.tv_nsec / 1000000; }
    t->len = f->len; t->mtime_s = f->mtime_s; t->mtime_ns = f->mtime_ns;
    t->atime_s = f->atime_s; t->atime_ns = f->atime_ns;
    snprintf(t->label, sizeof(t->label), "%s",
             uk_persist_guest_label(k, f));
    t->xfp = ukx_xattr_persist_fp(k, f->path); /* phase32 */
    t->nlink = f->nlink; t->link_grp = f->link_grp; /* phase33 */
    t->lower_dev = f->lower_dev; t->lower_ino = f->lower_ino; /* guest phase59 */
    uk_persist_writes++;
    return 0;
ioerr:
    uk_errseq_set(&f->wb_err, 5); /* EIO */
    uk_persist_errors++;
    fprintf(stderr, "ukernel: persist write-back failed at %s: %s\n",
            f->path, strerror(errno));
    return -5;
}

/* 执行统计 (--stats): overlay 上层写回 (overlay_w) 次数/耗时 */
static int uk_persist_sync_idx2(uk_kernel *k, int32_t fi, int force) {
    if (!uk_stats_on)
        return uk_persist_sync_idx2_body(k, fi, force);
    { uint64_t t0 = uk_stats_now_ns(), w0 = uk_persist_writes;
      int r = uk_persist_sync_idx2_body(k, fi, force);
      uk_stats_g.overlay_w_ns += uk_stats_now_ns() - t0;
      uk_stats_g.overlay_w += uk_persist_writes - w0;
      return r; }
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
            /* pip-temp round3: meta 空祖先剪枝不积存 */
            uk_persist_prune_parents3(host, "meta");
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
    /* RW-DELETE phase1: rename 入已删下层目录名 opaque
     * (旧子项不复活; 上层子项已在 memfs 不遮)。 */
    uk_persist_opaque_dir(k, new_mpath);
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
        int have_upper = 0, upper_dir = 0;
        if (!uk_persist_host(oh, sizeof(oh), "upper", old_mpath, "") &&
            !uk_persist_host(nh, sizeof(nh), "upper", new_mpath, "") &&
            lstat(oh, &st) == 0) {
            have_upper = 1;
            upper_dir = S_ISDIR(st.st_mode) ? 1 : 0;
        }
        /* 大文件节流 defer 的内容先强制落盘到新名 (write_atomic),
         * 再清旧上层; 否则宿主 rename 会把旧内容盖回新名。
         * persist phase143: 仅普通文件/符号链接走此面; 目录必须
         * 整树宿主 rename(oh, nh) (unlink 对目录无效, 旧面目录
         * rename 走进本支: unlink 失败被忽略、旧 upper 子树留在
         * 旧路径、新路径只建空目录, 重载后子文件全丢 — 实测
         * mv /tmp/pt /tmp/pt2 后 b.txt/link 消失)。 */
        fi = uk_file_find(k, new_mpath);
          /* apt9: rename 必须强制落盘新名再删旧 upper。旧面
           * sync_idx 字节节流 defer (<1MiB 不写却回 0) 后照样
           * unlink 旧 upper, dpkg status 双 rename 后 flush 前
           * 被杀 (VM 重启) 新旧两份同丢 (phase8 status/
           * status-old 0 字节)。rename 返回即新名 upper 齐,
           * 同真 fs rename 原子面; 普通写 defer 不变。
           * Seltran phase143: 目录 rename 不走此面 (整树宿主
           * rename 在下方, unlink 对目录无效)。 */
          if (!upper_dir && fi >= 0 && uk_persist_sync_force(k, fi) == 0 &&
              have_upper) {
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
                /* 跟踪表改名, 内容哈希不变 (phase142: 改路径须先摘
                 * 哈希再以全路径重插; 旧面 %.127s 截断长路径使
                 * site-packages 等深路径跟踪失效每次 flush 重写) */
                if (strcmp(old_mpath, new_mpath)) {
                    uk_persist_track *t =
                        uk_persist_track_find(old_mpath);
                    if (t) {
                        int32_t ti = (int32_t)(t - uk_persist_tracks);
                        uk_persist_track_drop(new_mpath);
                        uk_persist_thash_del(ti);
                        snprintf(t->path, sizeof(t->path), "%s",
                                 new_mpath);
                        uk_persist_thash_put(ti);
                    }
                }
            }
        } else {
            fi = uk_file_find(k, new_mpath);
            if (fi >= 0) (void)uk_persist_sync_force(k, fi); /* apt9 同上 */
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
            /* pip-temp round3: whiteout 空祖先剪枝 */
            uk_persist_prune_parents3(wh, "whiteout");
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
        for (j = 0; j < uk_persist_track_cap; j++)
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
    uk_persist_thash_rebuild(); /* phase142: 路径批量换名后重建索引 */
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
                uk_persist_prune_parents3(wh, "whiteout");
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
    for (j = 0; j < uk_persist_track_cap; j++) {
        char path[UK_PERSIST_MAXPATH];
        if (!uk_persist_tracks || !uk_persist_tracks[j].used) continue;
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
static void uk_persist_read_meta(uk_kernel *k, const char *mpath,
                                 uk_file *f) {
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
        /* host-rootfix: 旧 overlay meta 可能已把宿主 sandbox
         * uid/gid 写成 guest 属主 (10506), 装载归一为 0;
         * 真 guest 设的 0/42/1000 等不受影响。 */
        f->uid = uk_host_owner_norm_uid(uid);
        f->gid = uk_host_owner_norm_gid(gid);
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
          { const char *gp = strstr(text, " linkgrp=");
            if (gp) { /* phase33: 硬链接组读回。nlink=0 为
                       * 暂定标记, 装载完统一计数定 nlink
                       * (uk_persist_link_finalize); 旧 meta
                       * 无此字段维持单员不伪造组。 */
                unsigned long gv = strtoul(gp + 9, NULL, 10);
                if (gv && gv <= 0xfffffffful) {
                    f->link_grp = (uint32_t)gv;
                    f->nlink = 0;
                } }
            { const char *np = strstr(text, " nlink=");
              if (np) { /* guest phase63: 真值暂存 finalize 定版;
                         * 畸形/超界丢弃不伪造 */
                  unsigned long nv = strtoul(np + 7, NULL, 10);
                  if (nv >= 2 && nv <= 0xfffffful)
                      f->meta_nlink = (uint32_t)nv;
              } } }
          { const char *sp = strstr(text, " sehash=");
            if (sp) { /* phase73: 摘要读回 (64 hex 才收, 畸形丢弃) */
                size_t ln = strcspn(sp + 8, " \t\r\n");
                if (ln == 64) {
                    memcpy(f->sehash, sp + 8, 64);
                    f->sehash[64] = 0;
                }
            } }
          { const char *cp = strstr(text, " ctime=");
            if (cp) { /* phase34: ctime 读回恢复 guest ctime
                       * 并记对账时刻 (旧 meta 无此字段维持
                       * 装载时刻/meta_ctime_ns=0 不伪造) */
                long long cs = 0, cns = 0;
                if (sscanf(cp + 7, "%lld.%lld", &cs, &cns) >= 1 &&
                    cs > 0) {
                    f->ctime_s = cs; f->ctime_ns = cns;
                    f->meta_ctime_ns = (uint64_t)cs * 1000000000ull +
                                       (uint64_t)(cns > 0 ? cns : 0);
                }
            } }
          { const char *hp = strstr(text, " fhash=");
            if (hp) { /* phase34: fhash 与已装入上层内容比对,
                       * 不符记在途写标记供组内对账选胜者
                       * (旧 meta 无此字段不标记) */
                uint64_t hv = strtoull(hp + 7, NULL, 16);
                if (hv != uk_persist_hash(
                        f->data,
                        (f->mode & 0170000u) == 0040000u
                            ? 0 : f->len))
                    f->meta_hash_bad = 1;
            } }
          { const char *wp = strstr(text, " lower=");
            if (wp) { /* guest phase59: copy-up 下层身份
                       * 读回 (旧 meta 无字段维持 0 不伪造;
                       * 畸形/零 ino 丢弃)。 */
                unsigned long long ld = 0, li = 0;
                if (sscanf(wp + 7, "%llu:%llu", &ld, &li) == 2 &&
                    li) {
                    f->lower_dev = (uint64_t)ld;
                    f->lower_ino = (uint64_t)li;
                }
            } }
          { const char *ap = strstr(text, " atime=");
            if (ap) { /* phase35: atime 读回恢复 (显式设/relatime
                       * 跨重启同源; 旧 meta 无字段维持装载时刻
                       * 不伪造; 0/负 sec 显式值照收) */
                long long as = 0, ans = 0;
                if (sscanf(ap + 7, "%lld.%lld", &as, &ans) >= 1 &&
                    ans >= 0 && ans < 1000000000ll) {
                    f->atime_s = as; f->atime_ns = ans;
                }
            } } }
    }
    /* phase32: 首行后 xattr 行逐行读回入表 (旧 meta 无此行
     * 不伪造; 畸形行丢弃)。行长上限: 名 63B/值 256B 的
     * hex + 前缀 < 700, 1024 缓冲足够, 超长行 fgets 分段
     * 后缀不以 xattr 开头自然丢弃。 */
    { char line[1024];
      while (fgets(line, sizeof(line), fp)) {
          char hn[160], hv[600];
          if (sscanf(line, "xattr %159s %599s", hn, hv) == 2)
              ukx_xattr_persist_load(k, mpath, hn, hv);
          else if (sscanf(line, "xattr %159s", hn) == 1)
              ukx_xattr_persist_load(k, mpath, hn, "");
      } }
    fclose(fp);
}

/* go phase6: 装入 exact-fit 收缩单源 (承 phase5 普通文件面,
 * 扩目录/链接/节点面)。uk_file_new 预分配 UK_FILESZ=8192,
 * 目录/节点 len=0、链接 len=目标长, 全 GOROOT persist 目录
 * 1418 个即约 11.6MB 纯浪费常驻。收缩到 len (空留 1B
 * 非空指针), 后续写经 uk_file_ensure 倍增扩容语义不变;
 * realloc 失败保留原缓冲不丢内容。只放行, 写/读/删保留。 */
static void uk_persist_shrink6(uk_file *f) {
    if (f->shm_fd4 > 0) return; /* Python phase4 memfd 后备 */
    if (f->cap > f->len) {
        uint32_t want6 = f->len ? f->len : 1;
        uint8_t *nd6 = (uint8_t *)realloc(f->data, want6);
        if (nd6) { f->data = nd6; f->cap = want6; }
    }
}

/* go phase7: 装入普通文件 exact-size 预分配。旧面
 * uk_file_ensure 倍增到 2^k (memset 清零新增区) + fread
 * 全量覆写 + shrink6 realloc 再拷一遍: 全 GOROOT
 * persist 实测内容 216,322,270B, 倍增 cap 合计
 * 390,201,344B, 清零约 284.8MB + 收缩拷贝约
 * 216.3MB 两趟纯浪费 (装入段 CPU/RSS 同源)。
 * 已知 st_size 时直接 realloc 到 exact (空留 1B),
 * fread 后 cap==len, shrink6 成 no-op; fread 短读
 * (len<cap) 仍走 shrink6 收尾。memfd 后备回落
 * ensure 旧面。失败响亮跳过不截断。只放行,
 * 写/读/删保留 (后续写 ensure 倍增语义不变)。 */
static int uk_persist_exact7(uk_file *f, uint32_t need7) {
    uint32_t want7 = need7 ? need7 : 1;
    uint8_t *nd7;
    if (f->shm_fd4 > 0) return uk_file_ensure(f, need7);
    if (f->cap == want7) return 0;
    nd7 = (uint8_t *)realloc(f->data, want7);
    if (!nd7) return -1;
    f->data = nd7; f->cap = want7;
    return 0;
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
            char metahost[1024];
            k->files[fi].mode = 0040000u | (uint32_t)(st.st_mode & 07777);
            uk_persist_read_meta(k, mpath, &k->files[fi]);
            /* apt-keyring stubborn phase3: 隐式父目录 (为落
             * upper 文件而建, 无 meta) 的宿主目录 mode 是
             * 宿主隐私面 (mkdir 0700+setgid 继承=2700), 不是
             * guest 意图; 泄漏为 guest mode 后 /usr 等祖先
             * 对非 root 无 x, apt sandbox 降权 _apt 后 ld.so
             * 载 libc/libselinux EACCES、NSS dlopen 失败致
             * DNS Temporary failure。无 meta 时 guest mode
             * 取下层同名目录 mode, 无下层给 0755; 有 meta
             * (guest 真 mkdir/chmod) 照 meta 不动。只放行,
             * 写/读/删保留。 */
            if (uk_persist_host(metahost, sizeof(metahost),
                                "meta", mpath, ".ukmeta") ||
                access(metahost, F_OK) != 0) {
                char lower[1024];
                struct stat lst;
                k->files[fi].mode = 0040755u;
                if (k->rootfs_host[0] &&
                    snprintf(lower, sizeof(lower), "%s%s",
                             k->rootfs_host, mpath) <
                        (int)sizeof(lower) &&
                    stat(lower, &lst) == 0 && S_ISDIR(lst.st_mode))
                    k->files[fi].mode = 0040000u |
                        (uint32_t)(lst.st_mode & 07777);
            }
            uk_persist_shrink6(&k->files[fi]); /* go phase6 目录面 */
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
            uk_persist_read_meta(k, mpath, &k->files[fi]);
            k->files[fi].mode = 0120777u; /* 链接类型位不被 meta 覆盖 */
            uk_persist_shrink6(&k->files[fi]); /* go phase6 链接面 */
        } else if (S_ISREG(st.st_mode)) {
            FILE *fp;
            if (st.st_size > (off_t)UK_FILE_MAX ||
                uk_persist_exact7(&k->files[fi],
                                  (uint32_t)st.st_size)) {
                /* go phase7 exact-size 预分配 */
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
            uk_persist_read_meta(k, mpath, &k->files[fi]);
            if (!(k->files[fi].mode & 0170000u))
                k->files[fi].mode |= 0100000u;
            /* go phase5: 装入后 exact-fit 收缩。uk_file_new
             * 预分配 8192 + ensure 倍增, 全 GOROOT persist
             * 实测 cap 390MB vs 内容 216MB (浪费 174MB),
             * 装入段 RSS 峰 521MiB 宿主争用下 OOM 高发。
             * 收缩到 len (空文件留 1B 非空指针), 后续写
             * 经 uk_file_ensure 倍增扩容语义不变; realloc
             * 失败保留原缓冲不丢内容。只放行, 写/读/删保留。 */
            uk_persist_shrink6(&k->files[fi]); /* go phase6 单源 */
        } else {
            k->files[fi].used = 0;
            uk_persist_skipped++;
            continue;
        }
        /* 登记跟踪表: 装入内容即已落盘状态, flush 不重复写 */
        {
            uk_persist_track *t = uk_persist_track_new(mpath);
            if (t) {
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
                t->atime_s = k->files[fi].atime_s;
                t->atime_ns = k->files[fi].atime_ns;
                /* phase35: 标签面同节点装载登记; 此前漏记致
                 * 未变判定恒假、装入文件每 flush 全量重写,
                 * atime-only meta 捷径亦不可达 */
                snprintf(t->label, sizeof(t->label), "%s",
                         uk_persist_guest_label(k, &k->files[fi]));
                t->xfp = ukx_xattr_persist_fp(k, mpath); /* phase32 */
                /* phase33: 暂定组面原样登记; finalize 降级/
                 * 重映射后与文件面不符, flush 重写 meta 清理 */
                t->nlink = k->files[fi].nlink;
                t->link_grp = k->files[fi].link_grp;
                t->lower_dev = k->files[fi].lower_dev;
                t->lower_ino = k->files[fi].lower_ino;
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
        uk_persist_read_meta(k, mpath, &k->files[fi]);
        if (!uk_persist_is_node(k->files[fi].mode)) {
            k->files[fi].used = 0; /* 非节点陈旧 meta 不复活 */
            ukx_xattr_unlink(k, mpath); /* phase32 陈旧 xattr 同清 */
            continue;
        }
        k->files[fi].len = 0;
        uk_persist_shrink6(&k->files[fi]); /* go phase6 节点面 */
        { uk_persist_track *t = uk_persist_track_new(mpath); int i;
          if (t) {
              t->mode = k->files[fi].mode;
              t->uid = k->files[fi].uid;
              t->gid = k->files[fi].gid;
              t->rdev = k->files[fi].rdev;
              t->mtime_s = k->files[fi].mtime_s;
              t->mtime_ns = k->files[fi].mtime_ns;
              t->atime_s = k->files[fi].atime_s;
              t->atime_ns = k->files[fi].atime_ns;
              snprintf(t->label, sizeof(t->label), "%s",
                       uk_persist_guest_label(k, &k->files[fi]));
              t->xfp = ukx_xattr_persist_fp(k, mpath); /* phase32 */
              t->nlink = k->files[fi].nlink; /* phase33 同上 */
              t->link_grp = k->files[fi].link_grp;
              t->lower_dev = k->files[fi].lower_dev;
              t->lower_ino = k->files[fi].lower_ino;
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

/* rootfs-boot phase34: 硬链接组装载内容对账。上层每名
 * 一份副本, flush 中途崩溃可致组员内容/meta 分叉 (已
 * 同步员新、未同步员旧, 或内容已原子落盘而 meta 未写
 * 的在途写)。finalize 定组后逐组选胜者全组传播内容/
 * mode/uid/gid/mtime/ctime/标签/xattr, 同 inode 语义
 * 装载即收敛, 不等下次写传播。胜者序: meta fhash 与
 * 上层内容不符者优先 (在途写内容最新, meta 时刻仍旧),
 * 其次 meta ctime 最新 (setxattr/chmod 只动 ctime),
 * 其次 mtime 最新, 同刻分叉 (旧 meta 无 ctime/fhash)
 * 取路径字典序最小者确定性收敛。败者与胜者陈旧 meta
 * 跟踪面以 mtime_ns=-1 哨兵失效 (合法 ns 非负), 退出
 * flush 重写上层/meta 治愈落盘, 配额账本按原长计。
 * 混合类型/非普通文件组不整组对账 (硬链接本只普通
 * 文件, 伪造 meta 组登记不冒充)。扩容失败败者保留旧
 * 内容登记 (ENOSPC 面, 元数据仍传播)。 */
static int uk_persist_link_beats(uk_kernel *k, int a, int b) {
    uk_file *fa = &k->files[a], *fb = &k->files[b];
    if (fa->meta_hash_bad != fb->meta_hash_bad)
        return fa->meta_hash_bad;
    if (fa->meta_ctime_ns != fb->meta_ctime_ns)
        return fa->meta_ctime_ns > fb->meta_ctime_ns;
    if (fa->mtime_s != fb->mtime_s) return fa->mtime_s > fb->mtime_s;
    if (fa->mtime_ns != fb->mtime_ns)
        return fa->mtime_ns > fb->mtime_ns;
    return strcmp(fa->path, fb->path) < 0;
}
static void uk_persist_link_reconcile(uk_kernel *k, uint32_t grp) {
    int i, win = -1, cnt = 0, diverged = 0;
    uk_file *w;
    uint64_t wxfp;
    char *xd = NULL;
    size_t xl = 0;
    for (i = 0; i < UK_NFILE; i++) {
        if (!k->files[i].used || k->files[i].link_grp != grp ||
            k->files[i].nlink < 2)
            continue;
        if ((k->files[i].mode & 0170000u) != 0100000u) return;
        cnt++;
        if (win < 0 || uk_persist_link_beats(k, i, win)) win = i;
    }
    if (cnt < 2 || win < 0) return;
    w = &k->files[win];
    wxfp = ukx_xattr_persist_fp(k, w->path);
    for (i = 0; i < UK_NFILE && !diverged; i++) {
        uk_file *o = &k->files[i];
        if (!o->used || o->link_grp != grp || o->nlink < 2 ||
            i == win)
            continue;
        if (o->len != w->len ||
            (w->len && memcmp(o->data, w->data, w->len)) ||
            o->mode != w->mode || o->uid != w->uid ||
            o->gid != w->gid || o->mtime_s != w->mtime_s ||
            o->mtime_ns != w->mtime_ns ||
            o->ctime_s != w->ctime_s || o->ctime_ns != w->ctime_ns ||
            o->atime_s != w->atime_s || o->atime_ns != w->atime_ns ||
            strcmp(o->guest_label, w->guest_label) ||
            ukx_xattr_persist_fp(k, o->path) != wxfp)
            diverged = 1;
    }
    if (!diverged && !w->meta_hash_bad) return;
    xd = ukx_xattr_persist_dump(k, w->path, &xl);
    for (i = 0; i < UK_NFILE; i++) {
        uk_file *o = &k->files[i];
        uk_persist_track *t;
        if (!o->used || o->link_grp != grp || o->nlink < 2)
            continue;
        if (i != win) {
            if (!uk_file_ensure(o, w->len)) {
                memcpy(o->data, w->data, w->len);
                o->len = w->len;
            }
            o->mode = w->mode; o->uid = w->uid; o->gid = w->gid;
            o->mtime_s = w->mtime_s; o->mtime_ns = w->mtime_ns;
            o->ctime_s = w->ctime_s; o->ctime_ns = w->ctime_ns;
            o->atime_s = w->atime_s; o->atime_ns = w->atime_ns;
            o->ctx = w->ctx;
            memcpy(o->guest_label, w->guest_label,
                   sizeof(o->guest_label));
            o->meta_ctime_ns = w->meta_ctime_ns;
            o->meta_hash_bad = 0;
            ukx_xattr_unlink(k, o->path);
            if (xd) {
                char *p = xd;
                while (*p) {
                    char hn[160], hv[600];
                    if (sscanf(p, "xattr %159s %599s", hn, hv) == 2)
                        ukx_xattr_persist_load(k, o->path, hn, hv);
                    else if (sscanf(p, "xattr %159s", hn) == 1)
                        ukx_xattr_persist_load(k, o->path, hn, "");
                    p = strchr(p, '\n');
                    if (!p) break;
                    p++;
                }
            }
        }
        t = uk_persist_track_find(o->path);
        if (t) t->mtime_ns = -1; /* 哨兵: flush 治愈重写 */
    }
    w->meta_hash_bad = 0;
    free(xd);
    fprintf(stderr, "ukernel: persist link group %u reconciled "
                    "winner=%s members=%d (loud)\n",
            grp, w->path, cnt);
}

/* rootfs-boot phase33: 硬链接组装载收尾。read_meta 以
 * nlink=0 标记暂定组员 (linkgrp 原值恢复, ino 跨重启
 * 稳定); 全部装载后按组计数定 nlink: >=2 成组, 孤员
 * (他员已删/meta 未及落盘) 降级单员并换新组号。gen/
 * fwd 计数推进至已恢复组号之上, 防本会话新文件/新组
 * 碰撞误入恢复组; 与恢复组号碰撞的既有单员换新组号,
 * 与既有真组 (nlink>=2 非暂定) 碰撞的恢复组整体重
 * 映射 (跟踪面不符触发 flush 重写其 meta)。组号异常
 * 大 (非本实现可产出) 不推进计数, 同碰撞重映射。 */
static void uk_persist_link_finalize(uk_kernel *k) {
    /* inode-p0 phase1: 组表按当前容量堆分配 (旧栈/static
     * 定长 UK_NFILE 数组随动态容量失效) */
    uint32_t *grps = (uint32_t *)xmalloc(sizeof(uint32_t) *
                                          (UK_NFILE + 1));
    int ng = 0, i, j;
    /* phase34: 成组最终组号 (含重映射) 供装载对账 */
    uint32_t *fgrps = (uint32_t *)xmalloc(sizeof(uint32_t) *
                                           (UK_NFILE + 1));
    int nfg = 0;
    for (i = 0; i < UK_NFILE; i++) {
        uint32_t g;
        if (!k->files[i].used || k->files[i].nlink != 0) continue;
        g = k->files[i].link_grp;
        for (j = 0; j < ng; j++) if (grps[j] == g) break;
        if (j == ng) grps[ng++] = g;
    }
    if (!ng) { free(grps); free(fgrps); return; } /* inode-p0 phase1 */
    for (j = 0; j < ng; j++) {
        uint32_t g = grps[j], cnt = 0, newg = 0;
        int conflict = 0;
        if (g & 0x80000000u) {
            if ((g & 0x7fffffffu) < 0x40000000u &&
                uk_file_gen_ctr_fwd < (g & 0x7fffffffu))
                uk_file_gen_ctr_fwd = g & 0x7fffffffu;
            else if ((g & 0x7fffffffu) >= 0x40000000u) conflict = 1;
        } else if (g < 0x40000000u) {
            if (uk_file_gen_ctr < g) uk_file_gen_ctr = g;
        }
        /* intercept phase160: gen 段组号
         * [0x40000000,0x80000000) 为 copy-up 物化确定性
         * 身份 (phase159), 非异常大组号不冲突不重映射,
         * 也不推进创建 gen 计数。旧面 link 双名落盘后
         * 重启被整体重映射换号。只放行。 */
        { uint32_t truth = 0;
        for (i = 0; i < UK_NFILE; i++) {
            if (!k->files[i].used || k->files[i].link_grp != g)
                continue;
            if (k->files[i].nlink == 0) {
                cnt++;
                /* guest phase63: meta nlink 真值 (含未入组
                 * 下层余名) 大于上层组员数时定版真值 */
                if (k->files[i].meta_nlink > truth)
                    truth = k->files[i].meta_nlink;
            }
            else if (k->files[i].nlink >= 2) conflict = 1;
        }
        if (truth < cnt) truth = cnt;
        if (cnt >= 1 && truth >= 2 && conflict)
            newg = ++uk_file_gen_ctr;
        if (cnt >= 2) fgrps[nfg++] = newg ? newg : g;
        for (i = 0; i < UK_NFILE; i++) {
            if (!k->files[i].used || k->files[i].nlink != 0 ||
                k->files[i].link_grp != g)
                continue;
            if (truth >= 2) {
                /* guest phase63: 单员但真值>=2 (余名未入组
                 * 下层) 不降级, 组号/真值保留跨重启同源 */
                k->files[i].nlink = truth;
                if (newg) k->files[i].link_grp = newg;
                else { /* phase35: 组号未重映射时 meta linkgrp
                        * 本已正确, 跟踪面暂定 nlink=0 同步定版,
                        * 免每会话 flush 全量重写上层 (重映射/
                        * 降级面仍靠跟踪不符触发 meta 清理) */
                    uk_persist_track *t =
                        uk_persist_track_find(k->files[i].path);
                    if (t) { t->nlink = truth; t->link_grp = g; }
                }
            } else if (g >= 0x40000000u && g < 0x80000000u) {
                /* intercept phase160: gen 段单员不降级换号
                 * (rename/写打开/link 后删余名 copy-up
                 * 身份跨重启同号), 跟踪面同步定版免
                 * flush 重写。只放行。 */
                uk_persist_track *t =
                    uk_persist_track_find(k->files[i].path);
                k->files[i].nlink = 1;
                if (t) { t->nlink = 1; t->link_grp = g; }
            } else {
                k->files[i].nlink = 1;
                k->files[i].link_grp = ++uk_file_gen_ctr;
            }
        } }
    }
    /* 与恢复组号 (原值) 碰撞的既有单员换新组号, 防
     * ino 同值与组传播误伤 (单员 link_grp 本为其 gen,
     * 本会话装载序可与上会话组号重合)。 */
    for (i = 0; i < UK_NFILE; i++) {
        if (!k->files[i].used || k->files[i].nlink != 1 ||
            !k->files[i].link_grp ||
            /* intercept phase160: gen 段单员即恢复身份本身,
             * 不作碰撞单员换号 (创建 gen 计数段
             * <0x40000000 本不与 gen 段重合)。只放行。 */
            (k->files[i].link_grp >= 0x40000000u &&
             k->files[i].link_grp < 0x80000000u))
            continue;
        for (j = 0; j < ng; j++)
            if (k->files[i].link_grp == grps[j]) {
                k->files[i].link_grp = ++uk_file_gen_ctr;
                break;
            }
    }
    /* phase34: 恢复组内容对账 (崩溃分叉装载即收敛) */
    for (j = 0; j < nfg; j++)
        uk_persist_link_reconcile(k, fgrps[j]);
    free(grps); free(fgrps); /* inode-p0 phase1 */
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
    uk_destroyed_n = 0; /* phase66 */
    uk_idx_clear4b(&uk_wh_idx4b); /* phase4B 会话复位清索引 */
    uk_idx_clear4b(&uk_destroyed_idx4b);
    if (uk_destroyed_id_idx7b.slots) /* inode-p0 phase7B */
        memset(uk_destroyed_id_idx7b.slots, 0,
               (size_t)uk_destroyed_id_idx7b.cap * sizeof(int32_t));
    uk_destroyed_id_idx7b.indexed = 0;
    if (uk_wh_id_idx8b.slots) /* inode-p0 phase8B 会话复位清槽 */
        memset(uk_wh_id_idx8b.slots, 0,
               (size_t)uk_wh_id_idx8b.cap * sizeof(int32_t));
    uk_wh_id_idx8b.used = uk_wh_id_idx8b.tomb = 0;
    if (uk_persist_tracks) memset(uk_persist_tracks, 0,
        (size_t)uk_persist_track_cap * sizeof(*uk_persist_tracks)); /* inode-p0 phase2 */
    uk_persist_thash_clear(); /* phase142: 索引同清 */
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
    /* pip-temp round3: 装入前剪 meta/whiteout 既有空
     * 目录积存 (旧轮次残留逐轮线性积), 有标记保留。 */
    snprintf(sub, sizeof(sub), "%s/meta", uk_persist_dir);
    uk_persist_prune_tree3(sub, 0);
    snprintf(sub, sizeof(sub), "%s/whiteout", uk_persist_dir);
    uk_persist_prune_tree3(sub, 0);
    uk_persist_load_whiteouts(sub, "");
    { /* rootfs-boot phase66: 销毁账本装入 (坏行跳过计数) */
      char lp[1024], line[UK_PERSIST_MAXPATH + 96];
      FILE *lf;
      snprintf(lp, sizeof(lp), "%s/.uk-destroyed66",
               uk_persist_dir);
      lf = fopen(lp, "r");
      if (lf) {
          while (fgets(line, sizeof(line), lf)) {
              unsigned long long dv, ino;
              unsigned md;
              int off = 0;
              size_t ll;
              if (uk_destroyed_n >= uk_destroyed_cap &&
                  !uk_destroyed_grow2()) { /* inode-p0 phase2 */
                  uk_persist_skipped++;
                  continue;
              }
              if (sscanf(line, "%llu %llu %u %n",
                         &dv, &ino, &md, &off) != 3 || !off ||
                  line[off] != '/') {
                  uk_persist_skipped++;
                  continue;
              }
              ll = strlen(line + off);
              while (ll && (line[off + ll - 1] == '\n' ||
                            line[off + ll - 1] == '\r'))
                  line[off + --ll] = 0;
              if (!ll || ll >= UK_PERSIST_MAXPATH) {
                  uk_persist_skipped++;
                  continue;
              }
              snprintf(uk_destroyed_paths[uk_destroyed_n],
                       UK_PERSIST_MAXPATH, "%s", line + off);
              uk_destroyed_dev[uk_destroyed_n] = dv;
              uk_destroyed_ino[uk_destroyed_n] = ino;
              uk_destroyed_mode[uk_destroyed_n] = md;
              uk_destroyed_mnt_id[uk_destroyed_n] = 0;
              uk_destroyed_below_id[uk_destroyed_n] = 0;
              uk_destroyed_n++;
          }
          fclose(lf);
      } }
    snprintf(sub, sizeof(sub), "%s/upper", uk_persist_dir);
    uk_persist_load_walk(k, sub, "");
    snprintf(sub, sizeof(sub), "%s/meta", uk_persist_dir);
    uk_persist_load_nodes(k, sub, ""); /* phase74 节点重建 */
    uk_persist_link_finalize(k); /* phase33 硬链接组计数收尾 */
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
    snprintf(sub, sizeof(sub), "%s/.uk-destroyed66", uk_persist_dir);
    unlink(sub); /* phase66: 工厂重置账本同清 */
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
/* rootfs-boot phase38: 下层目录 copy-up 时给已打开的无绑定
 * 目录 fd 绑条目索引+代际 (phase37 边界销账)。打开时无
 * memfs 条目记 dir_fi=-1, 此后 copy-up (utimensat/chmod/
 * rename 等) 建条目又改名, getdents 回落 guest 路径查会
 * 落空或误落同名新目录; copy-up 是条目诞生点, 在此按
 * guest 路径同面绑定, 此后同 phase37 引用面 (改名索引/
 * 代际不变, 删除重建新代际不误落)。
 * rootfs-boot phase39: 别名打开的 fd 按打开时定的正典
 * 路径 dir_canon 匹配 (phase38 边界销账); copy-up 路径
 * 本身为别名形时亦展开正典再比, 两形任一同面即绑。 */
static void uk_dirfd_bind_copyup(uk_kernel *k, const char *guest,
                                 int32_t fi) {
    int i;
    char canon[UK_PATH_CAP];
    if (fi < 0 || (k->files[fi].mode & 0170000u) != 0040000u) return;
    snprintf(canon, sizeof(canon), "%s", guest);
    if (strcmp(guest, "/..") && strncmp(guest, "/../", 4)) {
        char exp_[UK_PATH_CAP];
        snprintf(exp_, sizeof(exp_), "%s", guest);
        if (uk_expand_links(k, exp_, sizeof(exp_), 1, 0, "/",
                            NULL) == 0)
            snprintf(canon, sizeof(canon), "%s", exp_);
    }
    for (i = 0; i < UK_NHOSTF; i++) {
        uk_hostfile *h = &k->hostfiles[i];
        if (h->used && h->is_dir && h->dir_fi < 0 &&
            !h->dir_deleted && /* phase42 已删不绑重建 */
            (!strcmp(h->guest, guest) ||
             !strcmp(h->guest, canon) ||
             (h->dir_canon[0] &&
              (!strcmp(h->dir_canon, guest) ||
               !strcmp(h->dir_canon, canon))))) {
            h->dir_fi = fi; h->dir_gen = k->files[fi].gen;
        }
    }
}
/* guest phase62: 下层普通文件是否已有同 lower 身份上层
 * 组员 (硬链接另一名已 copy-up)。读打开面据此决定先
 * copy-up 本名入组再读, 而非落宿主下层读陈旧内容;
 * 无组员回 -1 维持下层直读不全量 copy-up。 */
static int32_t uk_overlay_lower_sibling(uk_kernel *k,
                                        const char *guest) {
    char host[1024]; struct stat st; uint32_t i;
    if (uk_persist_whiteouted(k, guest)) return -1;
    if (uk_host_resolve(k, guest, host, sizeof(host), 0) != 0 ||
        lstat(host, &st) != 0 || !S_ISREG(st.st_mode))
        return -1;
    for (i = 0; i < UK_NFILE; i++)
        if (k->files[i].used && k->files[i].lower_ino &&
            k->files[i].lower_ino == (uint64_t)st.st_ino &&
            k->files[i].lower_dev == (uint64_t)st.st_dev &&
            (k->files[i].mode & 0170000u) == 0100000u)
            return (int32_t)i;
    return -1;
}
/* devenv-general phase14: 下层符号链接指向已被 upper
 * 盖住的目标时, follow stat/statx 须报 upper 目标
 * 身份, 与 open/fstat 同源。旧面落 host stat 跟随
 * 下层链接报下层目标 ino (libanl.so stat 288400 而
 * fstat 65540), ldconfig 按 (dev,ino) 对账 abort
 * 134。展开链接至最终 guest 路径, 目标在 memfs
 * 且非链接回其条目; 其余回 -1 维持下层直报。 */
static int32_t uk_overlay_link_target14(uk_kernel *k,
                                        const char *guest) {
    char exp_[UK_PATH_CAP], mpath[UK_PATH_CAP];
    int32_t fi;
    if (uk_persist_whiteouted(k, guest)) return -1;
    snprintf(exp_, sizeof(exp_), "%s", guest);
    if (uk_expand_links(k, exp_, sizeof(exp_), 1, 0, "/",
                        NULL) != 0)
        return -1;
    if (!strcmp(exp_, guest)) return -1;
    if (uk_persist_whiteouted(k, exp_)) return -1;
    uk_memfs_path(k, exp_, mpath, sizeof(mpath));
    fi = uk_file_find(k, mpath);
    if (fi < 0) return -1;
    if ((k->files[fi].mode & 0170000u) == 0120000u)
        return -1;
    return fi;
}
static int32_t uk_overlay_copyup_body(uk_kernel *k, const char *guest,
                                      const char *mpath) {
    int32_t fi = uk_file_find(k, mpath);
    char host[1024];
    struct stat st;
    if (fi >= 0) { uk_dirfd_bind_copyup(k, guest, fi); return fi; }
    if (uk_persist_whiteouted(k, guest)) return -1;
    if (uk_host_resolve(k, guest, host, sizeof(host), 0) != 0 ||
        lstat(host, &st) != 0) {
        /* debian13 phase6: 合成面是 guest 视图的下层, 写面
         * (chmod/chown/utimensat/rename/link/写打开) copy-up
         * 须物化生成内容+元数据入上层, 旧面恒 ENOENT 与
         * stat/open 存在面分叉。物化后条目非空接管合成面,
         * 内容/mode/属主随调用方改动 persist, 删/rename
         * 旧名 whiteout 不复活 (lower_exists 同源)。
         * 写/读/删保留, 只放行。 */
        if (uk_netview_etc_synth(k, guest)) {
            static char buf6[16384];
            int n6 = uk_netview_gen(k, guest, buf6, sizeof(buf6));
            uint32_t m6 = 0100644u, u6 = 0, g6 = 0;
            if (n6 < 0) return -1;
            (void)uk_netview_synth_meta(k, guest, &m6, &u6, &g6);
            fi = uk_file_new(k, mpath,
                             k->pol ? uk_label_for_path(k->pol,
                                                        guest) : 0);
            if (fi < 0) return -1;
            if (uk_file_ensure(&k->files[fi], (uint32_t)n6 + 1)) {
                k->files[fi].used = 0; return -1;
            }
            memcpy(k->files[fi].data, buf6, (size_t)n6);
            k->files[fi].len = (uint32_t)n6;
            k->files[fi].mode = m6;
            k->files[fi].uid = u6; k->files[fi].gid = g6;
            /* intercept phase159: 生成叶 copy-up 物化
             * 身份保留。旧面物化条目 ino=槽位/创建组号,
             * rename/link/写打开后换号 (link 双名
             * nlink=2 但 ino 异、rename 路径/fstat/原
             * gen ino 三面分叉)。link_grp 置 gen
             * ino-0x10000 同 phase150 fanotify 物化
             * 口径, uk_file_ino 同原 gen ino, link
             * 新名入组同号、rename 随条目迁移保号。
             * 只放行, 写/读/删保留。 */
            k->files[fi].link_grp = (uint32_t)(
                uk_gen_ino151(k, guest) - 0x10000ull);
            return fi;
        }
        /* debian13 phase6: 合成父目录 /var/lib/dbus 物化
         * 目录+machine-id 子项整树 (rename 随迁、chmod
         * 落条目、rmdir 子项在场 ENOTEMPTY 同真目录)。 */
        if (!strcmp(guest, "/var/lib/dbus") &&
            uk_netview_etc_synth(k, "/var/lib/dbus/machine-id")) {
            char cmp6[UK_PATH_CAP];
            fi = uk_file_new(k, mpath,
                             k->pol ? uk_label_for_path(k->pol,
                                                        guest) : 0);
            if (fi < 0) return -1;
            k->files[fi].mode = 0040755u;
            k->files[fi].uid = 0; k->files[fi].gid = 0;
            uk_dirfd_bind_copyup(k, guest, fi);
            if (snprintf(cmp6, sizeof(cmp6), "%s/machine-id",
                         mpath) < (int)sizeof(cmp6))
                (void)uk_overlay_copyup(k,
                                        "/var/lib/dbus/machine-id",
                                        cmp6);
            return fi;
        }
        return -1;
    }
    if (S_ISDIR(st.st_mode)) {
        uint32_t ou, og;
        fi = uk_file_new(k, mpath,
                         k->pol ? uk_label_for_path(k->pol, guest) : 0);
        if (fi < 0) return -1;
        k->files[fi].mode = 0040000u | (uint32_t)(st.st_mode & 07777);
        uk_lower_owner(k, &st, &ou, &og); /* host-rootfix */
        k->files[fi].uid = ou;
        k->files[fi].gid = og;
        uk_dirfd_bind_copyup(k, guest, fi); /* phase38 */
        return fi;
    }
    if (S_ISLNK(st.st_mode)) {
        /* rootfs-boot phase65: 下层符号链接硬链同普通文件
         * 身份面 (phase64 边界: 链接本体 fd nlink 恒 1、
         * 余名 unlink 不递减、标签/xattr 不锚余名)。copy-up
         * 先按 lower (dev,ino) 找已上层链接组员克隆目标/
         * 元数据/xattr 入组, 无则读下层目标; 盖 lower 身份
         * 戳并登记 nlink 真值 (st_nlink, 组员在以注册面
         * 为准防已删名加回), persist meta linkgrp/nlink/
         * lower 同普通文件面跨重启同源。 */
        int32_t sib = -1; uint32_t i, cnt = 0, nl;
        for (i = 0; i < UK_NFILE; i++)
            if (k->files[i].used && k->files[i].lower_ino &&
                k->files[i].lower_ino == (uint64_t)st.st_ino &&
                k->files[i].lower_dev == (uint64_t)st.st_dev &&
                (k->files[i].mode & 0170000u) == 0120000u) {
                sib = (int32_t)i; break;
            }
        fi = uk_file_new(k, mpath,
                         k->pol ? uk_label_for_path(k->pol, guest) : 0);
        if (fi < 0) return -1;
        if (sib >= 0) {
            uk_file *s = &k->files[sib], *d = &k->files[fi];
            char *xd; size_t xl = 0;
            if (uk_file_ensure(d, s->len)) {
                d->used = 0; return -1;
            }
            memcpy(d->data, s->data, s->len); d->len = s->len;
            d->mode = s->mode; d->uid = s->uid; d->gid = s->gid;
            d->rdev = s->rdev; d->ctx = s->ctx;
            memcpy(d->guest_label, s->guest_label,
                   sizeof(d->guest_label));
            memcpy(d->sehash, s->sehash, sizeof(d->sehash));
            d->atime_s = s->atime_s; d->atime_ns = s->atime_ns;
            d->mtime_s = s->mtime_s; d->mtime_ns = s->mtime_ns;
            d->ctime_s = s->ctime_s; d->ctime_ns = s->ctime_ns;
            d->mod_gen = s->mod_gen; d->attr_gen = s->attr_gen;
            d->rw_hint = s->rw_hint;
            if (!s->link_grp) s->link_grp = s->gen;
            d->link_grp = s->link_grp;
            s->link_peer = 1; d->link_peer = 1;
            xd = ukx_xattr_persist_dump(k, s->path, &xl);
            if (xd) {
                char *p = xd;
                while (*p) {
                    char hn[160], hv[600];
                    if (sscanf(p, "xattr %159s %599s", hn, hv) == 2)
                        ukx_xattr_persist_load(k, d->path, hn, hv);
                    else if (sscanf(p, "xattr %159s", hn) == 1)
                        ukx_xattr_persist_load(k, d->path, hn, "");
                    p = strchr(p, '\n');
                    if (!p) break;
                    p++;
                }
                free(xd);
            }
        } else {
            char tgt[UK_FILESZ];
            ssize_t tn = readlink(host, tgt, sizeof(tgt) - 1);
            if (tn < 0) { k->files[fi].used = 0; return -1; }
            tgt[tn] = 0;
            { char san[UK_PATH_CAP];
              uk_sanitize_guest_path(k, tgt, san, sizeof(san));
              snprintf(tgt, sizeof(tgt), "%s", san);
              tn = (ssize_t)strlen(tgt); }
            k->files[fi].mode = 0120777u;
            memcpy(k->files[fi].data, tgt, (size_t)tn);
            k->files[fi].len = (uint32_t)tn;
        }
        k->files[fi].lower_dev = (uint64_t)st.st_dev;
        k->files[fi].lower_ino = (uint64_t)st.st_ino;
        for (i = 0; i < UK_NFILE; i++)
            if (k->files[i].used &&
                k->files[i].link_grp == k->files[fi].link_grp)
                cnt++;
        nl = sib >= 0 ? k->files[sib].nlink
                      : (st.st_nlink > 0 ? uk_lower_nlink_face(k, &st) : 1); /* phase66 */
        if (nl < cnt) nl = cnt;
        for (i = 0; i < UK_NFILE; i++)
            if (k->files[i].used &&
                k->files[i].link_grp == k->files[fi].link_grp &&
                k->files[i].nlink < nl)
                k->files[i].nlink = nl;
        return fi;
    }
    if (!S_ISREG(st.st_mode)) return -1;
    /* guest phase62: 下层硬链接内容同 inode 面。此前每名
     * 各自 copy-up 下层原文, 经一名写/截断/改属性后另一
     * 名仍读陈旧下层 (内容按名分叉, xattr 面 phase61 已
     * 同源)。现 copy-up 先按 lower (dev,ino) 身份找已上
     * 层组员: 有则克隆组员当前内容/元数据/xattr 并入其
     * link_grp (后续写经 uk_link_propagate 全组同步, 删
     * 一名余名保留); 无则照旧读下层, 但 nlink 登记下层
     * 真值 (st_nlink>=2 时 persist meta 附 linkgrp, 单员
     * 装载 finalize 降级, 不误合并)。whiteout 名已在上方
     * 拒, 重建新文件 lower 身份不同不继承。 */
    {
        int32_t sib = -1; uint32_t i, cnt = 0, nl;
        for (i = 0; i < UK_NFILE; i++)
            if (k->files[i].used && k->files[i].lower_ino &&
                k->files[i].lower_ino == (uint64_t)st.st_ino &&
                k->files[i].lower_dev == (uint64_t)st.st_dev &&
                (k->files[i].mode & 0170000u) == 0100000u) {
                sib = (int32_t)i; break;
            }
        if (sib < 0 && st.st_size > (off_t)UK_FILE_MAX) return -1;
        fi = uk_file_new(k, mpath,
                         k->pol ? uk_label_for_path(k->pol, guest) : 0);
        if (fi < 0) return -1;
        if (sib >= 0) {
            uk_file *s = &k->files[sib], *d = &k->files[fi];
            char *xd; size_t xl = 0;
            if (uk_file_ensure(d, s->len)) {
                d->used = 0; return -1;
            }
            memcpy(d->data, s->data, s->len); d->len = s->len;
            d->mode = s->mode; d->uid = s->uid; d->gid = s->gid;
            d->rdev = s->rdev; d->ctx = s->ctx;
            memcpy(d->guest_label, s->guest_label,
                   sizeof(d->guest_label));
            memcpy(d->sehash, s->sehash, sizeof(d->sehash));
            d->atime_s = s->atime_s; d->atime_ns = s->atime_ns;
            d->mtime_s = s->mtime_s; d->mtime_ns = s->mtime_ns;
            d->ctime_s = s->ctime_s; d->ctime_ns = s->ctime_ns;
            d->mod_gen = s->mod_gen; d->attr_gen = s->attr_gen;
            d->rw_hint = s->rw_hint;
            if (!s->link_grp) s->link_grp = s->gen;
            d->link_grp = s->link_grp;
            s->link_peer = 1; d->link_peer = 1; /* phase60 */
            xd = ukx_xattr_persist_dump(k, s->path, &xl);
            if (xd) {
                char *p = xd;
                while (*p) {
                    char hn[160], hv[600];
                    if (sscanf(p, "xattr %159s %599s", hn, hv) == 2)
                        ukx_xattr_persist_load(k, d->path, hn, hv);
                    else if (sscanf(p, "xattr %159s", hn) == 1)
                        ukx_xattr_persist_load(k, d->path, hn, "");
                    p = strchr(p, '\n');
                    if (!p) break;
                    p++;
                }
                free(xd);
            }
        } else {
            FILE *hf = fopen(host, "rb");
            if (!hf) { k->files[fi].used = 0; return -1; }
            if (uk_file_ensure(&k->files[fi],
                               (uint32_t)st.st_size)) {
                k->files[fi].used = 0; fclose(hf); return -1;
            }
            k->files[fi].len = (uint32_t)fread(
                k->files[fi].data, 1, (size_t)st.st_size, hf);
            fclose(hf);
            k->files[fi].mode =
                0100000u | (uint32_t)(st.st_mode & 07777);
            { uint32_t ou, og; /* host-rootfix: copy-up 同源 */
              uk_lower_owner(k, &st, &ou, &og);
              k->files[fi].uid = ou; k->files[fi].gid = og; }
        }
        /* guest phase58: copy-up 来源下层身份盖章 */
        k->files[fi].lower_dev = (uint64_t)st.st_dev;
        k->files[fi].lower_ino = (uint64_t)st.st_ino;
        for (i = 0; i < UK_NFILE; i++)
            if (k->files[i].used &&
                k->files[i].link_grp == k->files[fi].link_grp)
                cnt++;
        /* guest phase63: 有组员时真值以注册面为准 (删名已
         * 递减; 下层 st_nlink 不随 whiteout 变, 照抄会把
         * 已删名加回)。无组员首入组才登记下层真值。 */
        nl = sib >= 0 ? k->files[sib].nlink
                      : (st.st_nlink > 0 ? uk_lower_nlink_face(k, &st) : 1); /* phase66 */
        if (nl < cnt) nl = cnt;
        for (i = 0; i < UK_NFILE; i++)
            if (k->files[i].used &&
                k->files[i].link_grp == k->files[fi].link_grp &&
                k->files[i].nlink < nl)
                k->files[i].nlink = nl;
        return fi;
    }
}
/* 执行统计 (--stats): overlay 读/copy-up (overlay_r) 次数/耗时 */
static int32_t uk_overlay_copyup(uk_kernel *k, const char *guest,
                                 const char *mpath) {
    if (!uk_stats_on)
        return uk_overlay_copyup_body(k, guest, mpath);
    { uint64_t t0 = uk_stats_now_ns();
      int32_t r = uk_overlay_copyup_body(k, guest, mpath);
      uk_stats_g.overlay_r_ns += uk_stats_now_ns() - t0;
      uk_stats_g.overlay_r++;
      return r; }
}

/* guest phase63: 删已改上层名转移。下层硬链一名已 copy-up
 * 改内容/xattr、余名未入组时删该名, 旧面余名仍读下层原文
 * (改动随删名丢失)。unlink 末上层员删除前扫下层树找同
 * (dev,ino) 余名 (非 whiteout、无上层条目、非挂载盖住),
 * copy-up 余名克隆当前内容/元数据/xattr 入组, 此后删名
 * whiteout 只遮本名, 余名上层真值跨重启保留。扫描有界
 * (条目预算/深度上限, 触限停扫登记面不冒充已转移); 只认
 * rootfs 下层树 (bind 挂载余名不扫), chroot 时只扫根前缀
 * 子树。写/读/删保留, 只放行。 */
static int uk_overlay_transfer_scan(uk_kernel *k, const char *hostdir,
                                    const char *guestdir,
                                    const char *del_guest,
                                    uint64_t dev, uint64_t ino,
                                    int depth, int *budget) {
    DIR *d;
    struct dirent *de;
    if (depth > 32 || *budget <= 0) return 0;
    d = opendir(hostdir);
    if (!d) return 0;
    while ((de = readdir(d)) != NULL) {
        char host[1024], guest[UK_PATH_CAP];
        struct stat st;
        if (!strcmp(de->d_name, ".") || !strcmp(de->d_name, ".."))
            continue;
        if (--*budget < 0) break;
        if (snprintf(host, sizeof(host), "%s/%s", hostdir,
                     de->d_name) >= (int)sizeof(host))
            continue;
        if (snprintf(guest, sizeof(guest), "%s/%s",
                     strcmp(guestdir, "/") ? guestdir : "",
                     de->d_name) >= (int)sizeof(guest))
            continue;
        if (lstat(host, &st) != 0) continue;
        if (S_ISDIR(st.st_mode)) {
            if (uk_overlay_transfer_scan(k, host, guest,
                                         del_guest, dev, ino,
                                         depth + 1, budget)) {
                closedir(d);
                return 1;
            }
            continue;
        }
        if ((!S_ISREG(st.st_mode) && !S_ISLNK(st.st_mode)) ||
            (uint64_t)st.st_dev != dev ||
            (uint64_t)st.st_ino != ino)
            continue; /* rootfs-boot phase65: 链接余名同转移 */
        if (!strcmp(guest, del_guest)) continue;
        if (uk_persist_whiteouted(k, guest)) continue;
        { char mpath[UK_PATH_CAP];
          uk_memfs_path(k, guest, mpath, sizeof(mpath));
          if (uk_file_find(k, mpath) >= 0) continue;
          if (uk_persist_under_mount(k, mpath)) continue;
          if (uk_overlay_copyup(k, guest, mpath) >= 0) {
              closedir(d);
              return 1;
          } }
    }
    closedir(d);
    return 0;
}
static void uk_overlay_transfer_lower(uk_kernel *k, int32_t fi,
                                      const char *del_guest) {
    uk_proc *p;
    char base[1024];
    uint32_t i;
    int budget = 200000;
    if (fi < 0 || fi >= UK_NFILE || !k->files[fi].used ||
        !k->files[fi].lower_ino ||
        ((k->files[fi].mode & 0170000u) != 0100000u &&
         (k->files[fi].mode & 0170000u) != 0120000u) ||
        k->files[fi].nlink < 2 || !k->rootfs_host[0])
        return; /* rootfs-boot phase65: 链接末上层员同转移 */
    /* 尚有其他上层组员承接内容时不扫树 */
    for (i = 0; i < UK_NFILE; i++)
        if (k->files[i].used && (int32_t)i != fi &&
            k->files[i].lower_ino == k->files[fi].lower_ino &&
            k->files[i].lower_dev == k->files[fi].lower_dev &&
            strncmp(k->files[i].path, "\001ukunlinked", 11))
            return;
    p = uk_cur_proc(k);
    if (!strcmp(p->root_prefix, "/"))
        snprintf(base, sizeof(base), "%s", k->rootfs_host);
    else if (snprintf(base, sizeof(base), "%s%s",
                      k->rootfs_host, p->root_prefix) >=
             (int)sizeof(base))
        return;
    (void)uk_overlay_transfer_scan(k, base, "/", del_guest,
                                   k->files[fi].lower_dev,
                                   k->files[fi].lower_ino,
                                   0, &budget);
}
/* guest phase64: 未入组下层硬链名被销毁 (unlink 下层名/
 * rename 覆盖下层名) 时, 已上层余员注册 nlink 真值逐名
 * 递减 (phase63 真值含未入组余名, 旧面销毁下层名不递减
 * 余名 nlink 恒多计)。下限为存活上层组员数, 递减后
 * touch ATTRIB 并落盘 meta nlink 跨重启同源。销毁前调用
 * (下层 inode 尚可对账); 上层名销毁走 uk_link_leave 不
 * 入此面防双递减。写/读/删保留, 只放行。 */
static void uk_overlay_lower_name_destroyed(uk_kernel *k,
                                            const char *guest) {
    char host[1024];
    struct stat st;
    uint32_t i, cnt = 0;
    if (uk_host_resolve(k, guest, host, sizeof(host), 0) != 0 ||
        lstat(host, &st) != 0 ||
        (!S_ISREG(st.st_mode) && !S_ISLNK(st.st_mode)) ||
        st.st_nlink < 2)
        return; /* rootfs-boot phase65: 链接下层名销毁同递减 */
    for (i = 0; i < UK_NFILE; i++)
        if (k->files[i].used &&
            k->files[i].lower_ino == (uint64_t)st.st_ino &&
            k->files[i].lower_dev == (uint64_t)st.st_dev &&
            strncmp(k->files[i].path, "\001ukunlinked", 11))
            cnt++;
    /* rootfs-boot phase66: 无上层余员时余名仍在下层,
     * 销毁名入账本供余名 stat/copy-up 对账递减 (有上层
     * 余员时下层第三名同靠账本, 上层余员走下方注册面
     * 递减不双扣)。 */
    { char mp66[UK_PATH_CAP];
      uk_memfs_path(k, guest, mp66, sizeof(mp66));
      uk_destroyed_add(k, mp66, (uint64_t)st.st_dev,
                       (uint64_t)st.st_ino,
                       (uint32_t)st.st_mode); }
    if (!cnt) return;
    for (i = 0; i < UK_NFILE; i++)
        if (k->files[i].used &&
            k->files[i].lower_ino == (uint64_t)st.st_ino &&
            k->files[i].lower_dev == (uint64_t)st.st_dev &&
            strncmp(k->files[i].path, "\001ukunlinked", 11) &&
            k->files[i].nlink > cnt) {
            k->files[i].nlink--;
            k->files[i].link_peer = 1;
            uk_file_touch(k, (int32_t)i, 4);
            (void)uk_persist_sync_idx(k, (int32_t)i);
        }
}
